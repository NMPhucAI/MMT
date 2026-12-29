import unittest
from urllib.parse import urlparse

import httpx

from windows.ogk_demo import EMAIL, PASSWORD, dashboard


class DemoLauncherTest(unittest.TestCase):
    def test_parent_can_sign_in_on_loopback(self):
        with dashboard() as url, httpx.Client(trust_env=False, follow_redirects=True) as client:
            self.assertEqual(urlparse(url).hostname, "127.0.0.1")
            self.assertEqual(client.get(url).status_code, 200)
            response = client.post(url, data={"email": EMAIL, "password": PASSWORD})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.url.path, "/parent")
