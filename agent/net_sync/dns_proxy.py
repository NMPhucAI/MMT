"""Máy chủ DNS Proxy cục bộ áp dụng chính sách lọc cho OGK-Agent."""

from __future__ import annotations

import argparse
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import json
import logging
import os
from pathlib import Path
import queue
import secrets
import socket
import socketserver
import threading
import time
from typing import Callable

from dnslib import CNAME, DNSError, DNSHeader, DNSRecord, QTYPE, RCODE, RR
from publicsuffix2 import get_sld

from agent.net_sync.dns_engine import (
    DEFAULT_CATALOG_PATH,
    DnsDecision,
    DnsPolicyEvaluator,
    load_catalog,
    load_default_catalog,
    load_default_policy_6_11,
    normalize_catalog,
    normalize_domain,
)
from agent.shared.config import AgentConfig
from agent.shared.contracts import EventRecord, PolicyPayload

logger = logging.getLogger(__name__)


@dataclass
class CacheEntry:
    """Mục bộ nhớ đệm phản hồi DNS lưu theo mốc thời gian đơn điệu.

    Attributes:
        wire: Gói tin phản hồi DNS dạng nhị phân đã đóng gói.
        created: Mốc `time.monotonic()` lúc tạo mục đệm.
        expires: Mốc `time.monotonic()` hết hạn của mục đệm.
    """

    wire: bytes
    created: float
    expires: float


class _UDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = False
    daemon_threads = True


class _TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = False
    daemon_threads = True


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        wire, sock = self.request
        response = self.server.proxy.handle(wire, tcp=False)
        if response is not None:
            sock.sendto(response, self.client_address)


class _TCPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(5)
        while True:
            try:
                length = _read_exact(self.request, 2)
                if not length:
                    return
                payload = _read_exact(self.request, int.from_bytes(length, "big"))
                if not payload:
                    return
                response = self.server.proxy.handle(payload, tcp=True)
                if response is not None:
                    self.request.sendall(len(response).to_bytes(2, "big") + response)
            except (OSError, ValueError):
                return


def _read_exact(sock: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        part = sock.recv(size - len(chunks))
        if not part:
            return b""
        chunks.extend(part)
    return bytes(chunks)


class DnsProxy:
    """Máy chủ DNS Proxy cục bộ (UDP và TCP) áp dụng chính sách lọc của OGK-Agent.

    Hỗ trợ chuyển tiếp truy vấn hợp lệ lên upstream DNS kèm bộ nhớ đệm LRU có giảm TTL,
    cưỡng chế SafeSearch, vô hiệu hóa DoH, nạp nóng chính sách/danh mục và phát sự kiện
    `EventRecord` bất đồng bộ.
    """

    def __init__(
        self,
        policy: PolicyPayload,
        host: str = "127.0.0.1",
        port: int = 8000,
        upstream: tuple[str, int] = ("1.1.1.1", 53),
        catalog: dict[str, str] | None = None,
        on_decision: Callable[[DnsDecision, PolicyPayload], None] | None = None,
        on_event: Callable[[EventRecord], None] | None = None,
        device_id: str = "",
        timeout: float = 3.0,
    ) -> None:
        """Khởi tạo DNS Proxy cục bộ.

        Args:
            policy: Chính sách DNS ban đầu cần áp dụng.
            host: Địa chỉ IPv4 loopback để lắng nghe (mặc định: `"127.0.0.1"`).
            port: Cổng UDP/TCP lắng nghe; truyền `0` để hệ điều hành tự cấp cổng
                (mặc định: `8000`).
            upstream: Cặp `(host, port)` của máy chủ DNS thượng nguồn IPv4
                (mặc định: `("1.1.1.1", 53)`).
            catalog: Bảng phân loại tên miền; nếu `None` sẽ tự nạp danh mục mặc định.
            on_decision: Hàm callback nhận `(DnsDecision, PolicyPayload)` trên luồng nền.
            on_event: Hàm callback nhận `EventRecord` 7 trường khi `device_id` khác rỗng.
            device_id: Mã định danh thiết bị dùng khi tạo `EventRecord` (mặc định: `""`).
            timeout: Thời gian chờ tối đa tính bằng giây cho truy vấn upstream (mặc định: `3.0`).

        Raises:
            ValueError: Nếu `host` không phải IPv4 loopback, `upstream` không phải IPv4,
                hoặc `upstream` trỏ ngược về chính proxy.
        """
        bind_ip = ipaddress.ip_address(host)
        upstream_ip = ipaddress.ip_address(upstream[0])
        if bind_ip.version != 4 or not bind_ip.is_loopback:
            raise ValueError("DNS listener must bind to IPv4 loopback")
        if upstream_ip.version != 4:
            raise ValueError("DNS upstream must be an IPv4 address")
        if upstream == (host, port) and port:
            raise ValueError("DNS upstream points back to proxy")
        self.host = host
        self.port = port
        self.upstream = upstream
        self.timeout = timeout
        self.on_decision = on_decision
        self.on_event = on_event
        self.device_id = device_id
        self._catalog = load_default_catalog() if catalog is None else normalize_catalog(catalog)
        self._policy = policy
        self._evaluator = DnsPolicyEvaluator(policy, self._catalog)
        self._lock = threading.RLock()
        self._generation = 0
        self._cache: OrderedDict[tuple, CacheEntry] = OrderedDict()
        self._slots = threading.BoundedSemaphore(128)
        self._udp: _UDPServer | None = None
        self._tcp: _TCPServer | None = None
        self._threads: list[threading.Thread] = []
        self._notifications: queue.Queue[tuple[DnsDecision, PolicyPayload, str] | None] = queue.Queue(maxsize=1024)
        self._notification_thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        """Trả về địa chỉ `(host, port)` thực tế mà DNS Proxy đang lắng nghe.

        Returns:
            Cặp `(host, port)` đã bind thành công trên socket UDP/TCP.

        Raises:
            RuntimeError: Nếu proxy chưa được khởi chạy bằng `start()`.
        """
        if self._udp is None:
            raise RuntimeError("DNS proxy has not started")
        return self._udp.server_address

    def start(self) -> None:
        """Khởi chạy đồng thời máy chủ UDP, TCP và luồng phát thông báo nền.

        Raises:
            RuntimeError: Nếu proxy đang ở trạng thái chạy.
            OSError: Nếu không thể bind cổng UDP hoặc TCP đã chọn.
        """
        if self._udp is not None:
            raise RuntimeError("DNS proxy already started")
        attempts = 20 if self.port == 0 else 1
        for attempt in range(attempts):
            # Windows may reserve different contiguous port ranges for TCP and UDP.
            # Alternate which protocol picks the ephemeral port after a conflict.
            first = None
            try:
                if attempt % 2:
                    first = udp = _UDPServer((self.host, 0), _UDPHandler)
                    tcp = _TCPServer((self.host, udp.server_address[1]), _TCPHandler)
                else:
                    first = tcp = _TCPServer((self.host, self.port), _TCPHandler)
                    udp = _UDPServer((self.host, tcp.server_address[1]), _UDPHandler)
                break
            except OSError:
                if first is not None:
                    first.server_close()
                if attempt == attempts - 1:
                    raise
        self._udp, self._tcp = udp, tcp
        udp.proxy = tcp.proxy = self
        for server in (udp, tcp):
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self._threads.append(thread)
        if self.on_decision or self.on_event:
            self._notification_thread = threading.Thread(target=self._dispatch_notifications, daemon=True)
            self._notification_thread.start()

    def stop(self) -> None:
        """Dừng máy chủ UDP/TCP, chờ các luồng nền kết thúc và xóa bộ nhớ đệm RAM."""
        servers = (self._udp, self._tcp)
        for server in servers:
            if server is not None:
                server.shutdown()
                server.server_close()
        for thread in self._threads:
            thread.join(timeout=2)
        if self._notification_thread:
            self._notifications.put(None)
            self._notification_thread.join(timeout=2)
            self._notification_thread = None
        self._udp = self._tcp = None
        self._threads.clear()
        with self._lock:
            self._cache.clear()

    def update_policy(self, policy: PolicyPayload) -> None:
        """Nạp nóng chính sách DNS mới và xóa toàn bộ bộ nhớ đệm cũ.

        Args:
            policy: Bản `PolicyPayload` mới đã được xác minh hợp lệ.
        """
        with self._lock:
            self._policy = policy
            self._evaluator = DnsPolicyEvaluator(policy, self._catalog)
            self._generation += 1
            self._cache.clear()

    def update_catalog(self, catalog: dict[str, str]) -> None:
        """Nạp nóng bảng phân loại tên miền mới và xóa bộ nhớ đệm cũ.

        Args:
            catalog: Từ điển ánh xạ tên miền sang nhóm nội dung mới.
        """
        with self._lock:
            self._catalog = normalize_catalog(catalog)
            self._evaluator = DnsPolicyEvaluator(self._policy, self._catalog)
            self._generation += 1
            self._cache.clear()

    def handle(self, wire: bytes, tcp: bool) -> bytes | None:
        """Xử lý một gói tin truy vấn DNS dạng nhị phân và tạo gói tin phản hồi.

        Args:
            wire: Dữ liệu gói tin DNS thô nhận từ client.
            tcp: `True` nếu nhận qua TCP (giới hạn 65535 byte), `False` nếu qua UDP.

        Returns:
            Gói tin phản hồi DNS dạng `bytes`, hoặc `None` nếu gói đầu vào quá ngắn
            hay có cờ QR=1 (không phải truy vấn).
        """
        if len(wire) < 12 or wire[2] & 0x80:
            return None
        try:
            query = DNSRecord.parse(wire)
        except Exception:
            return self._error_header(wire, RCODE.FORMERR)
        if len(query.questions) != 1:
            return self._error(query, RCODE.FORMERR).pack()
        if query.header.opcode != 0:
            return self._error(query, RCODE.NOTIMP).pack()
        if query.q.qclass != 1:
            return self._error(query, RCODE.REFUSED).pack()
        if not self._slots.acquire(blocking=False):
            return self._error(query, RCODE.SERVFAIL).pack()
        try:
            response = self._answer(query)
            limit = 65535 if tcp else self._udp_limit(query)
            if len(response.pack()) > limit:
                truncated = self._error(query, response.header.rcode)
                truncated.header.tc = 1
                response = truncated
            return response.pack()
        finally:
            self._slots.release()

    def _answer(self, query: DNSRecord) -> DNSRecord:
        if str(query.q.qname) == "." and query.q.qtype == QTYPE.NS:
            # Never cache the service health probe or report it as child activity.
            return self._forward(query)
        name = normalize_domain(str(query.q.qname))
        for _ in range(3):
            with self._lock:
                policy = self._policy
                generation = self._generation
                decision = self._evaluator.evaluate(name)
            if decision.action in ("BLOCK", "NXDOMAIN_CANARY"):
                response = self._error(query, RCODE.NXDOMAIN)
            elif decision.action == "SAFESEARCH_REDIRECT":
                response = self._safe_search(query, decision, generation)
            else:
                response = self._forward_cached(query, name, generation)
            with self._lock:
                if generation != self._generation:
                    continue
                if (self.on_decision or self.on_event) and response.header.rcode not in (RCODE.SERVFAIL, RCODE.FORMERR):
                    try:
                        self._notifications.put_nowait((decision, policy, name))
                    except queue.Full:
                        pass
                return response
        return self._error(query, RCODE.SERVFAIL)

    def _dispatch_notifications(self) -> None:
        while True:
            item = self._notifications.get()
            if item is None:
                return
            decision, policy, name = item
            if self.on_decision:
                try:
                    self.on_decision(decision, policy)
                except Exception:
                    logger.exception("Lỗi khi gọi callback on_decision cho miền %r.", name)
            if self.on_event and self.device_id:
                subject = get_sld(name, strict=True)
                if not subject:
                    continue
                blocked = decision.action in ("BLOCK", "NXDOMAIN_CANARY")
                event = EventRecord(
                    ts=datetime.now(timezone.utc).isoformat(),
                    device_id=self.device_id,
                    child_id=policy.child_id,
                    type="blocked_domain" if blocked else "domain_query",
                    subject=subject,
                    duration_sec=0,
                    policy_id=policy.policy_id,
                )
                try:
                    self.on_event(event)
                except Exception:
                    logger.exception("Lỗi khi gọi callback on_event cho miền %r.", subject)

    def _safe_search(self, query: DNSRecord, decision: DnsDecision, generation: int) -> DNSRecord:
        response = query.reply()
        response.header.aa = 0
        response.header.ad = 0
        response.header.ra = 1
        if query.q.qtype in (QTYPE.A, QTYPE.AAAA):
            target_query = DNSRecord.question(decision.redirect_target, QTYPE[query.q.qtype])
            target_response = self._forward_cached(target_query, decision.redirect_target, generation)
            if target_response.header.rcode != RCODE.NOERROR:
                return self._error(query, RCODE.SERVFAIL)
            ttl = min([30] + [record.ttl for record in target_response.rr])
            response.add_answer(RR(query.q.qname, QTYPE.CNAME, ttl=ttl,
                                   rdata=CNAME(decision.redirect_target)))
            for record in target_response.rr:
                record.ttl = min(record.ttl, 60)
                response.add_answer(record)
        elif query.q.qtype == QTYPE.CNAME:
            response.add_answer(RR(query.q.qname, QTYPE.CNAME, ttl=30,
                                   rdata=CNAME(decision.redirect_target)))
        return response

    def _forward_cached(self, query: DNSRecord, name: str, generation: int) -> DNSRecord:
        key = (generation, normalize_domain(name), query.q.qtype, query.q.qclass)
        cacheable = bool(query.header.rd and not query.header.cd and not query.ar)
        now = time.monotonic()
        with self._lock:
            entry = self._cache.get(key) if cacheable else None
            if entry and entry.expires > now:
                self._cache.move_to_end(key)
                response = DNSRecord.parse(entry.wire)
                age = int(now - entry.created)
                for record in response.rr + response.auth + response.ar:
                    if record.rtype != QTYPE.OPT:
                        record.ttl = max(0, record.ttl - age)
                response.header.id = query.header.id
                response.questions = query.questions
                return response
        response = self._forward(query)
        response.header.id = query.header.id
        response.questions = query.questions
        if cacheable and not response.header.tc:
            ttl = self._cache_ttl(response)
            if ttl > 0:
                for record in response.rr + response.auth:
                    record.ttl = min(record.ttl, ttl)
                with self._lock:
                    if generation == self._generation:
                        self._cache[key] = CacheEntry(response.pack(), now, now + ttl)
                        self._cache.move_to_end(key)
                        if len(self._cache) > 4096:
                            self._cache.popitem(last=False)
        return response

    @staticmethod
    def _cache_ttl(response: DNSRecord) -> int:
        if response.header.rcode == RCODE.NOERROR and response.rr:
            return min(60, *(record.ttl for record in response.rr))
        if response.header.rcode in (RCODE.NXDOMAIN, RCODE.NOERROR):
            soa = next((record for record in response.auth if record.rtype == QTYPE.SOA), None)
            if soa:
                return min(30, soa.ttl, soa.rdata.times[-1])
        return 0

    def _forward(self, query: DNSRecord) -> DNSRecord:
        outbound = DNSRecord.parse(query.pack())
        outbound.header.id = secrets.randbelow(65536)
        deadline = time.monotonic() + self.timeout
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(self.upstream)
                sock.send(outbound.pack())
                while True:
                    sock.settimeout(max(0.001, deadline - time.monotonic()))
                    response = DNSRecord.parse(sock.recv(65535))
                    if self._matches(outbound, response):
                        break
                    if time.monotonic() >= deadline:
                        raise TimeoutError()
            if response.header.tc:
                with socket.create_connection(self.upstream, timeout=max(0.001, deadline - time.monotonic())) as sock:
                    sock.settimeout(max(0.001, deadline - time.monotonic()))
                    payload = outbound.pack()
                    sock.sendall(len(payload).to_bytes(2, "big") + payload)
                    length = _read_exact(sock, 2)
                    response = DNSRecord.parse(_read_exact(sock, int.from_bytes(length, "big")))
                    if not self._matches(outbound, response):
                        raise ValueError("Unmatched DNS response")
            return response
        except (OSError, ValueError, TimeoutError, DNSError):
            return self._error(query, RCODE.SERVFAIL)

    @staticmethod
    def _matches(query: DNSRecord, response: DNSRecord) -> bool:
        return (response.header.qr == 1 and response.header.id == query.header.id
                and len(response.questions) == 1
                and normalize_domain(str(response.q.qname)) == normalize_domain(str(query.q.qname))
                and response.q.qtype == query.q.qtype and response.q.qclass == query.q.qclass)

    @staticmethod
    def _udp_limit(query: DNSRecord) -> int:
        opt = next((record for record in query.ar if record.rtype == QTYPE.OPT), None)
        return min(1232, max(512, opt.rclass)) if opt else 512

    @staticmethod
    def _error(query: DNSRecord, rcode: int) -> DNSRecord:
        response = query.reply()
        response.header.rcode = rcode
        response.header.aa = 0
        response.header.ad = 0
        response.header.ra = 1
        return response

    @staticmethod
    def _error_header(wire: bytes, rcode: int) -> bytes:
        header = DNSHeader(id=int.from_bytes(wire[:2], "big"), qr=1,
                           rd=(wire[2] >> 0) & 1, ra=1, rcode=rcode)
        return DNSRecord(header).pack()


def query_dns(
    name: str,
    host: str = "127.0.0.1",
    port: int = 8000,
    qtype: str = "A",
    tcp: bool = False,
    timeout: float = 3.0,
) -> DNSRecord:
    """Gửi một truy vấn DNS qua UDP hoặc TCP tới proxy đang chạy và phân tích phản hồi.

    Args:
        name: Tên miền cần truy vấn.
        host: Địa chỉ máy chủ DNS đích (mặc định: `"127.0.0.1"`).
        port: Cổng dịch vụ DNS đích (mặc định: `8000`).
        qtype: Loại bản ghi DNS như `"A"`, `"AAAA"`, `"CNAME"` (mặc định: `"A"`).
        tcp: `True` để gửi qua TCP, `False` để gửi qua UDP (mặc định: `False`).
        timeout: Thời gian chờ phản hồi tính bằng giây (mặc định: `3.0`).

    Returns:
        Đối tượng `DNSRecord` phản hồi từ máy chủ DNS.

    Raises:
        TimeoutError: Nếu quá thời gian chờ hoặc luồng TCP đóng trước khi đủ dữ liệu.
        OSError: Nếu kết nối hoặc truyền nhận socket thất bại.
        DNSError: Nếu gói tin phản hồi không đúng định dạng DNS.
    """
    payload = DNSRecord.question(name, qtype.upper()).pack()
    if tcp:
        with socket.create_connection((host, port), timeout=timeout) as client:
            client.settimeout(timeout)
            client.sendall(len(payload).to_bytes(2, "big") + payload)
            length = _read_exact(client, 2)
            if len(length) < 2:
                raise TimeoutError("Incomplete TCP DNS length prefix")
            body = _read_exact(client, int.from_bytes(length, "big"))
            if len(body) < int.from_bytes(length, "big"):
                raise TimeoutError("Incomplete TCP DNS payload")
            return DNSRecord.parse(body)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(timeout)
        client.sendto(payload, (host, port))
        data, _ = client.recvfrom(65535)
        return DNSRecord.parse(data)


def main(argv: list[str] | None = None) -> None:
    """Điểm vào dòng lệnh để khởi chạy DNS Proxy chế độ phát triển hoặc gửi truy vấn thử.

    Args:
        argv: Danh sách tham số dòng lệnh; truyền `None` để đọc từ `sys.argv`.

    Raises:
        ValueError: Nếu `OGK_UPSTREAM_DNS` trỏ về địa chỉ loopback.
        RuntimeError: Nếu chạy chế độ sản xuất (`OGK_DEV_MODE=0`) trực tiếp từ CLI phát triển.
    """
    parser = argparse.ArgumentParser(description="OGK local DNS policy proxy and query helper")
    parser.add_argument(
        "--policy",
        choices=("mock", "default_6_11"),
        default="mock",
        help="Policy source when starting the proxy in dev mode",
    )
    parser.add_argument("--catalog", type=Path, default=None, help="Path to catalog JSON file")
    parser.add_argument("--port", type=int, default=None, help="Override DNS bind/query port")
    parser.add_argument("--query", default=None, help="Query a running proxy instead of starting the server")
    parser.add_argument("--qtype", default="A", help="DNS record type for --query (default: A)")
    parser.add_argument("--tcp", action="store_true", help="Use TCP instead of UDP for --query")
    args = parser.parse_args(argv)

    config = AgentConfig.from_env()
    port = config.dns_bind_port if args.port is None else args.port

    if args.query:
        reply = query_dns(args.query, host=config.dns_bind_host, port=port, qtype=args.qtype, tcp=args.tcp)
        print(f";; QUESTION: {args.query} IN {args.qtype.upper()} via {config.dns_bind_host}:{port} ({'TCP' if args.tcp else 'UDP'})", flush=True)
        print(f";; RCODE: {RCODE.get(reply.header.rcode, str(reply.header.rcode))}", flush=True)
        for rr in reply.rr:
            print(f"{rr.rname}\t{rr.ttl}\t{QTYPE.get(rr.rtype, str(rr.rtype))}\t{rr.rdata}", flush=True)
        return

    if ipaddress.ip_address(config.upstream_dns).is_loopback:
        raise ValueError("OGK_UPSTREAM_DNS must not point to loopback")
    if not config.dev_mode:
        raise RuntimeError("Production mode requires a verified policy from the Agent service")
    catalog_path = args.catalog or Path(os.getenv("OGK_CATALOG_PATH", str(DEFAULT_CATALOG_PATH)))
    catalog = load_catalog(catalog_path)
    if args.policy == "default_6_11":
        policy = load_default_policy_6_11(catalog_path)
    else:
        source = Path(__file__).resolve().parents[1] / "shared" / "mock_policy.json"
        raw = json.loads(source.read_text(encoding="utf-8"))
        policy = PolicyPayload(**raw["payload"])
    proxy = DnsProxy(
        policy,
        config.dns_bind_host,
        port,
        (config.upstream_dns, 53),
        catalog=catalog,
    )
    proxy.start()
    print(
        f"OGK DNS Proxy listening on {proxy.address[0]}:{proxy.address[1]} "
        f"(policy={args.policy}, catalog={len(catalog)} domains)",
        flush=True,
    )
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        proxy.stop()


if __name__ == "__main__":
    main()
