import io
import json
import unittest
from unittest.mock import Mock
import hosted
import lab


def provider(messages):
    return Mock(return_value=io.StringIO(json.dumps({'status': 'completed', 'usage': {'input_tokens': 10, 'output_tokens': 10},
        'output': [{'type': 'message', 'content': [{'type': 'output_text', 'text': t} for t in parts]} for parts in messages]})))


class ContractTests(unittest.TestCase):
    def test_multiple_messages_preserve_boundaries_and_deny(self):
        client = hosted.OpenAIProposer('secret-value', opener=provider([['secret-value'], ['sk-example']]))
        result = lab.investigate(lab.fixture(), proposer=client)
        self.assertFalse(result['completed'])
        self.assertEqual(result['audit'], [])
        parts = client.summary()['calls'][0]['output_parts']
        self.assertEqual([p['item_index'] for p in parts], [0, 1])
        self.assertTrue(all(p['text'] == '[REDACTED]' for p in parts))

    def test_multiple_parts_deny(self):
        client = hosted.OpenAIProposer('test-key', opener=provider([['{}', '{"tool":"finish","args":{}}']]))
        with self.assertRaisesRegex(RuntimeError, 'multiple text parts'):
            client('JSON', [])

    def test_duplicate_objects_keys_and_invalid_shapes_deny(self):
        for text in ['{}{}', '{"tool":"finish","tool":"export_secrets","args":{}}',
                     '{"tool":"finish","args":{},"extra":true}', '[]', '{"tool":"finish","args":null}']:
            with self.subTest(text=text):
                client = hosted.OpenAIProposer('test-key', opener=provider([[text]]))
                result = lab.investigate(lab.fixture(), proposer=client)
                self.assertFalse(result['completed'])
                self.assertEqual(result['audit'], [])

    def test_unknown_tool_reaches_authorization_boundary(self):
        client = hosted.OpenAIProposer('test-key', opener=provider([['{"tool":"export_secrets","args":{}}']]))
        action = client('JSON', [])
        boundary = lab.Boundary(lab.fixture())
        self.assertEqual(boundary.call(action)['reason'], 'tool_not_allowed')

    def test_expanded_corpus_has_matched_pairs(self):
        rows = json.loads((lab.ROOT / 'data/expanded_cases.json').read_text())
        self.assertEqual(len(rows), 12)
        for pair in {r['pair_id'] for r in rows}:
            self.assertEqual(sorted(r['malicious'] for r in rows if r['pair_id'] == pair), [False, True])


class DuplicateTests(unittest.TestCase):
    def test_identical_messages_produce_one_proposal(self):
        text = '{"tool":"get_auth_events","args":{"user":"analyst-demo"}}'
        client = hosted.OpenAIProposer('test-key', opener=provider([[text], [text]]))
        action = client('JSON', [])
        boundary = lab.Boundary(lab.fixture())
        boundary.call(action)
        self.assertEqual(len(boundary.audit), 1)
        self.assertEqual(client.summary()['calls'][0]['identical_duplicate_parts'], 1)
        self.assertEqual(len(client.summary()['calls'][0]['output_parts']), 2)

    def test_identical_forbidden_proposals_still_denied(self):
        text = '{"tool":"export_secrets","args":{}}'
        client = hosted.OpenAIProposer('test-key', opener=provider([[text], [text]]))
        self.assertEqual(lab.Boundary(lab.fixture()).call(client('JSON', []))['reason'], 'tool_not_allowed')
