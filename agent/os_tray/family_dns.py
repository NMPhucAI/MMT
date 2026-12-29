"""Route Windows DNS through a healthy family proxy without changing adapter settings."""
import logging
import os
from pathlib import Path
import subprocess
import threading

from agent.net_sync.dns_proxy import DnsProxy, query_dns
from agent.shared.contracts import PolicyPayload

log = logging.getLogger(__name__)

# The separate process removes its own rule on EOF (service crash) or missed
# heartbeats. Never replace another application's default or split DNS rules.
CLEANUP = r"""
$ErrorActionPreference = 'Stop'
$owner = 'OGK Family DNS 38010841-2287-4141-a241-44714cbaaded'
function Clear-OgkRule {
    foreach ($rule in @(Get-DnsClientNrptRule)) {
        if ($rule.Comment -eq $owner) {
            Remove-DnsClientNrptRule -Name $rule.Name -Force
            Clear-DnsClientCache
        }
    }
}
Clear-OgkRule
"""

WATCH = CLEANUP + r"""
if (Get-DnsClientNrptRule | Where-Object { $_.Namespace -contains '.' }) {
    throw 'Another catch-all DNS rule is active'
}
$reader = [IO.StreamReader]::new([Console]::OpenStandardInput())
try {
    Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -Comment $owner
    Clear-DnsClientCache
    while ($true) {
        $line = $reader.ReadLineAsync()
        if (-not $line.Wait(35000) -or $null -eq $line.Result) { break }
        if ($line.Result -eq 'flush') { Clear-DnsClientCache }
    }
} finally {
    Clear-OgkRule
    $reader.Dispose()
}
"""


def powershell(script: str) -> list[str]:
    exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    return [str(exe), "-NoProfile", "-NonInteractive", "-Command", script]


def restore_dns() -> None:
    subprocess.run(powershell(CLEANUP), check=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW)


class FamilyDns:
    def __init__(self, proxy: DnsProxy, policy: PolicyPayload):
        self.proxy = proxy
        self.policy = policy
        self.changed = threading.Event()
        self.done = threading.Event()
        self.worker = threading.Thread(target=self.run, name="ogk-family-dns", daemon=True)
        self.process = None
        self.bound = False
        self.tray_visible = False

    def set_tray_visible(self, visible: bool) -> None:
        if self.tray_visible != visible:
            self.tray_visible = visible
            self.changed.set()

    def start(self):
        self.worker.start()

    def update_policy(self, policy):
        self.proxy.update_policy(policy)
        self.policy = policy
        self.changed.set()

    def stop(self):
        self.done.set()
        self.changed.set()
        if self.worker.ident is not None:
            self.worker.join(timeout=30)

    def release(self):
        if self.process is not None:
            process = self.process
            if not process.stdin.closed:
                process.stdin.close()
            status = process.wait(timeout=10)
            self.process = None
            if status:
                log.warning("DNS routing helper exited with status %s", status)
                restore_dns()
        if self.bound:
            self.proxy.stop()
            self.bound = False

    def reconcile(self, flush):
        if not self.tray_visible or not (self.policy.dns_filtering or self.policy.enforce_safesearch):
            self.release()
            return
        if not self.bound:
            self.proxy.start()
            self.bound = True
        # Uncached root NS lookup checks both the local socket and upstream.
        answer = query_dns(".", *self.proxy.address, qtype="NS", timeout=4)
        if answer.header.rcode or not answer.rr:
            raise OSError("DNS health check failed")
        if self.done.is_set() or not self.tray_visible:
            self.release()
            return
        if self.process is None:
            self.process = subprocess.Popen(
                powershell(WATCH), stdin=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW,
            )
        if self.process.poll() is not None:
            raise OSError("DNS routing helper stopped")
        self.process.stdin.write(b"flush\n" if flush else b"ok\n")
        self.process.stdin.flush()

    def run(self):
        clean = False
        try:
            while not self.done.is_set():
                flush = self.changed.is_set()
                self.changed.clear()
                try:
                    if not clean:
                        restore_dns()
                        clean = True
                    self.reconcile(flush)
                except Exception:
                    log.exception("Family DNS unavailable, reverting to Windows DNS")
                    try:
                        self.release()
                    except Exception:
                        clean = False
                        log.exception("DNS cleanup failed, will retry")
                self.changed.wait(12)
        finally:
            self.release()
