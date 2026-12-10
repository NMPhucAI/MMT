import json
import socket
import socketserver
import threading
import time
import unittest
from pathlib import Path

from dnslib import A, DNSRecord, QTYPE, RR

from agent.shared.contracts import ContentCategory, PolicyPayload
from agent.net_sync.dns_engine import (
    DEFAULT_TEST_DOMAINS_PATH,
    DnsPolicyEvaluator,
    load_default_policy_6_11,
)


def sample_policy():
    source = Path(__file__).resolve().parents[2] / "agent/shared/mock_policy.json"
    return PolicyPayload(**json.loads(source.read_text(encoding="utf-8"))["payload"])


class Upstream(socketserver.ThreadingUDPServer):
    allow_reuse_address = True

    def __init__(self):
        self.queries = []
        super().__init__(("127.0.0.1", 0), UpstreamHandler)


class UpstreamHandler(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        query = DNSRecord.parse(data)
        self.server.queries.append(str(query.q.qname).lower())
        reply = query.reply()
        reply.add_answer(RR(query.q.qname, QTYPE.A, ttl=2, rdata=A("192.0.2.42")))
        sock.sendto(reply.pack(), self.client_address)


class ProxyTests(unittest.TestCase):
    def test_category_block_after_explicit_allow(self):
        policy = sample_policy()
        policy.domain_rules.append({"domain": "study.example", "allowed": True})
        evaluator = DnsPolicyEvaluator(policy, {"example": "social", "study.example": "social"})
        self.assertEqual(evaluator.evaluate("study.example").action, "ALLOW")
        self.assertEqual(evaluator.evaluate("play.example").action, "BLOCK")

    def test_udp_block_allow_cache_and_safesearch(self):
        from agent.net_sync.dns_proxy import DnsProxy

        upstream = Upstream()
        thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        proxy = DnsProxy(sample_policy(), host="127.0.0.1", port=0, upstream=upstream.server_address)
        proxy.start()
        try:
            def ask(name):
                packet = DNSRecord.question(name)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.settimeout(2)
                    client.sendto(packet.pack(), proxy.address)
                    data, _ = client.recvfrom(4096)
                return DNSRecord.parse(data)

            blocked = ask("a.blocked-sim-01.example")
            self.assertEqual(blocked.header.rcode, 3)
            self.assertEqual(upstream.queries, [])
            allowed = ask("study.example")
            self.assertEqual(str(allowed.rr[0].rdata), "192.0.2.42")
            ask("study.example")
            self.assertEqual(upstream.queries.count("study.example."), 1)
            safe = ask("www.google.com")
            self.assertEqual(str(safe.rr[0].rdata), "forcesafesearch.google.com.")
            self.assertIn("forcesafesearch.google.com.", upstream.queries)
        finally:
            proxy.stop()
            upstream.shutdown()
            upstream.server_close()

    def test_tcp_and_policy_update_override_cached_allow(self):
        from agent.net_sync.dns_proxy import DnsProxy

        upstream = Upstream()
        thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        proxy = DnsProxy(sample_policy(), port=0, upstream=upstream.server_address)
        proxy.start()
        try:
            packet = DNSRecord.question("study.example")
            payload = packet.pack()
            with socket.create_connection(proxy.address, timeout=2) as client:
                client.sendall(len(payload).to_bytes(2, "big") + payload)
                size = int.from_bytes(client.recv(2), "big")
                allowed = DNSRecord.parse(client.recv(size))
            self.assertEqual(allowed.header.rcode, 0)
            policy = sample_policy()
            policy.domain_rules.append({"domain": "study.example", "allowed": False})
            proxy.update_policy(policy)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(2)
                client.sendto(payload, proxy.address)
                blocked = DNSRecord.parse(client.recvfrom(4096)[0])
            self.assertEqual(blocked.header.rcode, 3)
            self.assertEqual(upstream.queries.count("study.example."), 1)
        finally:
            proxy.stop()
            upstream.shutdown()
            upstream.server_close()

    def test_invalid_and_upstream_failure(self):
        from agent.net_sync.dns_proxy import DnsProxy

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as vacant:
            vacant.bind(("127.0.0.1", 0))
            missing_upstream = vacant.getsockname()
        proxy = DnsProxy(sample_policy(), port=0, upstream=missing_upstream, timeout=0.1)
        proxy.start()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(2)
                client.sendto(DNSRecord.question("study.example").pack(), proxy.address)
                failure = DNSRecord.parse(client.recvfrom(4096)[0])
                self.assertEqual(failure.header.rcode, 2)
                client.sendto(b"\x12\x34\x01\x00" + b"\0" * 8, proxy.address)
                malformed = DNSRecord.parse(client.recvfrom(4096)[0])
                self.assertEqual(malformed.header.rcode, 1)
        finally:
            proxy.stop()

    def test_block_event_uses_registered_domain(self):
        from agent.net_sync.dns_proxy import DnsProxy

        events = []
        proxy = DnsProxy(sample_policy(), port=0, device_id="device-test", on_event=events.append)
        proxy.start()
        try:
            query = DNSRecord.question("sub.dns.google")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(2)
                client.sendto(query.pack(), proxy.address)
                self.assertEqual(DNSRecord.parse(client.recvfrom(4096)[0]).header.rcode, 3)
            deadline = time.monotonic() + 2
            while not events and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0].subject, "dns.google")
            self.assertEqual(events[0].type, "blocked_domain")
            self.assertEqual(len(vars(events[0])), 7)
        finally:
            proxy.stop()

    def test_startup_releases_udp_when_tcp_port_is_busy(self):
        from agent.net_sync.dns_proxy import DnsProxy

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen()
            port = occupied.getsockname()[1]
            proxy = DnsProxy(sample_policy(), port=port)
            with self.assertRaises(OSError):
                proxy.start()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
                check.bind(("127.0.0.1", port))

    def test_event_uses_full_question_to_identify_multilevel_suffix(self):
        from agent.net_sync.dns_proxy import DnsProxy

        events = []
        policy = sample_policy()
        policy.domain_rules.append({"domain": "school.co.uk", "allowed": False})
        proxy = DnsProxy(policy, port=0, device_id="device-test", on_event=events.append)
        proxy.start()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(2)
                client.sendto(DNSRecord.question("a.school.co.uk").pack(), proxy.address)
                client.recvfrom(4096)
            deadline = time.monotonic() + 2
            while not events and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(events[0].subject, "school.co.uk")
        finally:
            proxy.stop()

    def test_proxy_default_catalog_60_domains_and_catalog_reload(self):
        from agent.net_sync.dns_proxy import DnsProxy

        test_items = json.loads(DEFAULT_TEST_DOMAINS_PATH.read_text(encoding="utf-8"))["domains"]
        upstream = Upstream()
        thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        proxy = DnsProxy(
            load_default_policy_6_11(),
            host="127.0.0.1",
            port=0,
            upstream=upstream.server_address,
        )
        proxy.start()
        try:
            def ask(name):
                packet = DNSRecord.question(name)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.settimeout(2)
                    client.sendto(packet.pack(), proxy.address)
                    data, _ = client.recvfrom(4096)
                return DNSRecord.parse(data)

            for item in test_items:
                reply = ask(item["domain"])
                if item["expected_action_6_11"] == "BLOCK":
                    self.assertEqual(reply.header.rcode, 3, msg=item["domain"])
                    self.assertNotIn(f"{item['domain']}.", upstream.queries)
                else:
                    self.assertEqual(reply.header.rcode, 0, msg=item["domain"])
                    self.assertEqual(str(reply.rr[0].rdata), "192.0.2.42", msg=item["domain"])

            updated_policy = load_default_policy_6_11()
            updated_policy.blocked_categories.append(ContentCategory.GAMING.value)
            proxy.update_policy(updated_policy)
            self.assertEqual(ask("roblox.com").header.rcode, 3)

            self.assertEqual(ask("custom-sim.example").header.rcode, 0)
            proxy.update_catalog({"custom-sim.example": ContentCategory.INAPPROPRIATE.value})
            self.assertEqual(ask("custom-sim.example").header.rcode, 3)
        finally:
            proxy.stop()
            upstream.shutdown()
            upstream.server_close()

    def test_query_dns_helper_udp_and_tcp(self):
        from agent.net_sync.dns_proxy import DnsProxy, query_dns

        upstream = Upstream()
        thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        proxy = DnsProxy(sample_policy(), host="127.0.0.1", port=0, upstream=upstream.server_address)
        proxy.start()
        try:
            host, port = proxy.address
            blocked = query_dns("blocked-sim-01.example", host=host, port=port, qtype="A", tcp=False)
            self.assertEqual(blocked.header.rcode, 3)

            allowed_udp = query_dns("study.example", host=host, port=port, qtype="A", tcp=False)
            self.assertEqual(allowed_udp.header.rcode, 0)
            self.assertEqual(str(allowed_udp.rr[0].rdata), "192.0.2.42")

            allowed_tcp = query_dns("study.example", host=host, port=port, qtype="A", tcp=True)
            self.assertEqual(allowed_tcp.header.rcode, 0)
            self.assertEqual(str(allowed_tcp.rr[0].rdata), "192.0.2.42")

            safe = query_dns("www.google.com", host=host, port=port, qtype="A", tcp=False)
            self.assertEqual(safe.header.rcode, 0)
            self.assertEqual(str(safe.rr[0].rdata), "forcesafesearch.google.com.")
        finally:
            proxy.stop()
            upstream.shutdown()
            upstream.server_close()

    def test_demo_dns_f2_runner_passes_all_checks(self):
        from agent.net_sync.demo_dns_f2 import run_demo

        summary = run_demo(live=False)
        self.assertTrue(summary["all_passed"])
        self.assertGreaterEqual(summary["catalog_count"], 200)
        self.assertEqual(summary["total_test_domains"], 60)
        self.assertEqual(summary["block_rate_root"], 1.0)
        self.assertEqual(summary["block_rate_sub"], 1.0)
        self.assertEqual(summary["edu_fp_root"], 0)
        self.assertEqual(summary["edu_fp_sub"], 0)
        self.assertTrue(summary["events_valid"])


if __name__ == "__main__":
    unittest.main()
