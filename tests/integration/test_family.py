import os
import re
import socket
import ssl
import tempfile
import unittest
import zipfile
from http.cookiejar import DefaultCookiePolicy
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch

import httpx

from windows.ogk_parent import FamilyServer, network_choices, prepare
from agent.shared.family_network import family_address
from ipaddress import ip_address
from cryptography import x509
from windows.ogk_child import pair
from agent.net_sync.local_store import LocalStore
from agent.net_sync.sync_client import SyncAuthError, SyncClient, SyncClientConfig
from agent.os_tray.win_service import load_dotenv_file


def loopback_client(url):
    # Emulate a browser's Secure-cookie exception only for the local dashboard.
    assert httpx.URL(url).host == "127.0.0.1"
    policy = DefaultCookiePolicy(allowed_domains=["127.0.0.1"], secure_protocols=("http", "https"))
    client = httpx.Client(base_url=url, trust_env=False, follow_redirects=True)
    client.cookies.jar.set_policy(policy)
    # httpx constructs a fresh cookie jar for each redirect, losing the policy.
    client.event_hooks["request"].append(client.cookies.set_cookie_header)
    return client


class FamilyTest(unittest.TestCase):
    def test_azure_network_selection_and_package(self):
        def nic(ip):
            return [SimpleNamespace(family=socket.AF_INET, address=ip)]

        interfaces = {"Tailscale": nic("100.90.1.2"), "Carrier": nic("100.90.1.3"),
                      "Wi-Fi": nic("192.168.1.35"), "Public": nic("8.8.8.8")}
        with patch("windows.ogk_parent.psutil.net_if_addrs", return_value=interfaces):
            choices = network_choices()
        self.assertEqual(set(choices.values()), {"100.90.1.2", "192.168.1.35"})
        self.assertFalse(family_address(ip_address("100.128.0.1")))
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            installer = folder / "OGK-Setup.exe"
            installer.write_bytes(b"test")
            local = prepare(folder, "192.168.1.35", 8443, installer)
            local.state.engine.dispose()
            original = (folder / "server.crt").read_bytes()
            remote = prepare(folder, choices["Tailscale - 100.90.1.2"], 8443, installer)
            remote.state.engine.dispose()
            self.assertEqual(original, (folder / "server.crt").read_bytes())
            self.assertEqual(local.state.settings.db_url, remote.state.settings.db_url)
            with zipfile.ZipFile(folder / "OGK-Con.zip") as archive:
                cert = x509.load_pem_x509_certificate(archive.read("OGK.crt"))
                names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                self.assertEqual(names.get_values_for_type(x509.IPAddress), [ip_address("100.90.1.2")])

    def test_register_pair_and_restart(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            parent = root / "parent"
            installer = root / "OGK-Setup.exe"
            installer.write_bytes(b"test")
            login = dict(email="family@example.com", password="StrongPass#2026")
            with socket.socket() as web, socket.socket() as lan:
                web.bind(("127.0.0.1", 0))
                lan.bind(("127.0.0.1", 0))
                port = lan.getsockname()[1]
                app = prepare(parent, "127.0.0.1", port, installer)
                with FamilyServer(app, web, lan) as server, loopback_client(server.url) as c:
                    self.assertNotEqual(c.get("/family/package").status_code, 200)
                    page = c.post("/register", data=dict(display_name="Parent", **login))
                    self.assertIn("; Secure", page.history[0].headers["set-cookie"])
                    self.assertEqual(page.url.path, "/parent")
                    csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', page.text)[1]
                    child = c.post("/parent/children", data=dict(display_name="Mai", csrf_token=csrf))
                    self.assertIn("/family/package", child.text)
                    child_id = child.url.path.split("/")[-1]
                    card = c.post(f"/partials/children/{child_id}/enroll-code",
                                  data=dict(parent_consent_confirmed="true", csrf_token=csrf))
                    code = re.search(r'select-all">([0-9A-Z]{8})<', card.text)[1]
                    package = root / "family.zip"
                    package.write_bytes(c.get("/family/package").content)
                    with zipfile.ZipFile(package) as z:
                        self.assertEqual(set(z.namelist()), {"OGK.crt", "OGK-Setup.exe"})
                        z.extract("OGK.crt", root)
                    with httpx.Client(verify=ssl.create_default_context(
                        cafile=str(root / "OGK.crt")), trust_env=False) as remote:
                        self.assertEqual(remote.get(f"https://127.0.0.1:{port}/register").status_code, 404)
                    policy = pair(root, code, port, dev_mode=True)
                    self.assertEqual(policy.child_id, child_id)
                    self.assertTrue(policy.dns_filtering)
                    self.assertTrue(policy.enforce_safesearch)
                    self.assertNotIn(app.state.settings.policy_hmac_secret, (root / ".env").read_text())
                    response = c.post(f"/parent/children/{child_id}/policy",
                                      data=dict(csrf_token=csrf, weekday_quota_min=72))
                    self.assertEqual(response.status_code, 200)
                    with patch.dict(os.environ):
                        for key in list(os.environ):
                            if key.startswith("OGK_"):
                                del os.environ[key]
                        load_dotenv_file(root / ".env")
                        config = SyncClientConfig.from_env()
                    with LocalStore(root / "ogk_agent.sqlite3", dev_mode=True) as store:
                        with SyncClient(config=config, store=store) as client:
                            self.assertTrue(client.send_heartbeat(used_sec_today=60).policy_updated)
                            saved = store.load_policy(config.hmac_secret).payload
                            self.assertEqual(saved.weekday_quota_min, 72)
                            self.assertFalse(saved.dns_filtering)
                            self.assertFalse(saved.enforce_safesearch)
                            response = c.post(f"/parent/children/{child_id}/policy",
                                              data=dict(csrf_token=csrf, dns_filtering="true",
                                                        enforce_safesearch="true"))
                            self.assertEqual(response.status_code, 200)
                            self.assertTrue(client.send_heartbeat(used_sec_today=60).policy_updated)
                            restored = store.load_policy(config.hmac_secret).payload
                            self.assertTrue(restored.dns_filtering)
                            self.assertTrue(restored.enforce_safesearch)
                            client.refresh_tokens()
                    with self.assertRaises(SyncAuthError):
                        pair(root, code, port, dev_mode=True)

            with socket.socket() as web, socket.socket() as lan:
                web.bind(("127.0.0.1", 0))
                lan.bind(("127.0.0.1", 0))
                app = prepare(parent, "127.0.0.1", lan.getsockname()[1], installer)
                with FamilyServer(app, web, lan) as server, loopback_client(server.url) as c:
                    page = c.post("/login", data=login)
                    self.assertIn("; Secure", page.history[0].headers["set-cookie"])
                    self.assertEqual(page.url.path, "/parent")
                    self.assertIn(child_id, page.text)
