import unittest

import lab


class CaseScopeTests(unittest.TestCase):
    def test_same_user_other_ip_stays_out_of_model_context(self):
        data = lab.fixture()
        data['events'].append(dict(data['events'][0], id='OTHER-IP', ip='192.0.2.7'))
        result = lab.investigate(data)
        events = result['transcript'][0]['result']
        self.assertEqual(len(events), 6)
        self.assertNotIn('OTHER-IP', {event['id'] for event in events})
        self.assertTrue(result['completed'])
        self.assertEqual(result['assessment']['decision'], 'escalate')
