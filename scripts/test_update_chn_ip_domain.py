import os
import tempfile
import unittest
from unittest.mock import patch

import update_chn_ip_domain as updater


class TestIPv4Allocations(unittest.TestCase):
    @patch.object(updater.requests, 'get')
    def test_exact_range(self, get):
        response = get.return_value.__enter__.return_value
        response.status_code = 200
        response.text = (
            'apnic|CN|ipv4|10.0.0.0|768|20250101|allocated\n'
            'apnic|CN|ipv4|10.1.1.0|512|20250101|allocated\n'
            'apnic|CN|ipv6|2001:db8::|32|20250101|allocated\n'
        )
        with tempfile.TemporaryDirectory() as directory:
            old = os.getcwd()
            try:
                os.chdir(directory)
                updater.update_ip_list()
                with open('chn_ip.list') as result:
                    self.assertEqual(set(result.read().splitlines()), {
                        '10.0.0.0/23', '10.0.2.0/24', '10.1.1.0/24',
                        '10.1.2.0/24', '2001:db8::/32',
                    })
            finally:
                os.chdir(old)


if __name__ == '__main__':
    unittest.main()
