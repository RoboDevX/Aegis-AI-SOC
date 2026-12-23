import io
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

import hosted


class TransportTests(unittest.TestCase):
    def test_reject_unexpected_destination_before_network(self):
        with patch('urllib.request.build_opener') as opener:
            for url in ['https://example.invalid/', hosted.ENDPOINT + '/extra']:
                with self.assertRaises(ValueError):
                    hosted.secure_urlopen(urllib.request.Request(url, data=b'{}'))
            opener.assert_not_called()

    def test_redirect_cannot_forward_credentials(self):
        request = urllib.request.Request(hosted.ENDPOINT, data=b'{}')
        response = io.BytesIO()
        response.code = 302
        response.msg = 'Found'
        response.info = lambda: {'location': 'https://example.invalid/'}
        with patch.object(urllib.request.HTTPSHandler, 'https_open', return_value=response) as send:
            with self.assertRaises(urllib.error.HTTPError) as raised:
                hosted.secure_urlopen(request)
            self.assertEqual(raised.exception.code, 302)
            self.assertEqual(send.call_count, 1)
