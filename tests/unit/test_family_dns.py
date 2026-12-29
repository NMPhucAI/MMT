from dataclasses import replace
import json
import os
import subprocess
from unittest.mock import Mock, patch

import pytest
from dnslib import QTYPE, RR, NS, RCODE

from agent.net_sync.dns_engine import load_default_policy_6_11
from agent.net_sync.dns_proxy import DnsProxy, query_dns
from agent.os_tray.family_dns import FamilyDns, WATCH, powershell
from agent.shared.contracts import PolicyPayload, SignedPolicyEnvelope


def test_existing_policy_and_signed_switch():
    policy = load_default_policy_6_11()
    original = json.loads(policy.canonical_json())
    assert "dns_filtering" not in original
    assert PolicyPayload(**original).dns_filtering
    envelope = SignedPolicyEnvelope.sign(policy, "test")
    assert not replace(envelope, payload=replace(policy, dns_filtering=False)).verify("test")


def test_family_dns_live_switches_and_cleanup():
    policy = replace(load_default_policy_6_11(), domain_rules=[
        {"domain": "games.test", "allowed": False},
    ])
    proxy = DnsProxy(policy, port=0)
    family = FamilyDns(proxy, policy)
    family.set_tray_visible(True)
    helper = Mock()
    helper.poll.return_value = None
    helper.stdin.closed = False
    helper.wait.return_value = 0

    def upstream(query):
        response = query.reply()
        if query.q.qtype == QTYPE.NS:
            response.add_answer(RR(".", QTYPE.NS, rdata=NS("ns.test.")))
        return response

    with patch.object(proxy, "_forward", side_effect=upstream), \
            patch("agent.os_tray.family_dns.subprocess.Popen", return_value=helper), \
            patch.object(subprocess, "CREATE_NO_WINDOW", 0, create=True), \
            patch.dict(os.environ, {"SystemRoot": "C:/Windows"}):
        try:
            for filtering, safe in [(True, True), (True, False), (False, True)]:
                family.update_policy(replace(policy, dns_filtering=filtering, enforce_safesearch=safe))
                family.reconcile(True)
                blocked = query_dns("sub.games.test", *proxy.address).header.rcode == RCODE.NXDOMAIN
                assert blocked == filtering
                result = query_dns("www.google.com", *proxy.address, qtype="CNAME", tcp=True)
                assert bool(result.rr) == safe
            family.update_policy(replace(policy, dns_filtering=False, enforce_safesearch=False))
            family.reconcile(True)
            helper.stdin.close.assert_called_once()
            assert not family.bound
        finally:
            family.release()


def test_failed_probe_never_routes():
    proxy = Mock(address=("127.0.0.1", 53))
    family = FamilyDns(proxy, load_default_policy_6_11())
    family.set_tray_visible(True)
    with patch("agent.os_tray.family_dns.query_dns", side_effect=TimeoutError), \
            patch("agent.os_tray.family_dns.restore_dns"), \
            patch("agent.os_tray.family_dns.subprocess.Popen") as start:
        proxy.stop.side_effect = family.stop
        family.run()
        start.assert_not_called()
        proxy.stop.assert_called_once()


@pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell")
def test_helper_removes_own_rule_when_service_pipe_closes():
    script = WATCH.replace("DnsClientNrptRule", "FakeRule").replace("DnsClientCache", "FakeCache")
    stubs = """
    function Get-FakeRule { $script:rule }
    function Add-FakeRule($Namespace,$NameServers,$Comment) {
        $script:rule=[pscustomobject]@{Name='test';Comment=$Comment}
        'added'
    }
    function Remove-FakeRule { 'removed' }
    function Clear-FakeCache { 'flushed' }
    """
    result = subprocess.run(powershell(stubs + script), input=b"flush\nok\n",
                            capture_output=True, check=True, timeout=10)
    assert result.stdout.splitlines() == [b"added", b"flushed", b"flushed", b"removed", b"flushed"]
