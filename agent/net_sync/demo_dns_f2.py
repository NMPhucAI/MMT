"""Kịch bản kiểm chứng đầu-cuối DNS F2 sử dụng `catalog_200.json` và `test_domains_60.json`."""

from __future__ import annotations

import argparse
import json
import socketserver
import sys
import threading
from typing import Any

from dnslib import A, QTYPE, RCODE, RR

from agent.net_sync.dns_engine import (
    DEFAULT_CATALOG_PATH,
    DEFAULT_TEST_DOMAINS_PATH,
    DnsDecision,
    load_catalog,
    load_default_policy_6_11,
)
from agent.net_sync.dns_proxy import DnsProxy, query_dns
from agent.shared.config import AgentConfig
from agent.shared.contracts import ContentCategory, EventRecord, PolicyPayload


class _DemoUpstreamHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data, sock = self.request
        from dnslib import DNSRecord

        query = DNSRecord.parse(data)
        qname = str(query.q.qname).lower()
        self.server.queries.append(qname)
        reply = query.reply()
        if qname == "forcesafesearch.google.com.":
            ip = "216.239.38.120"
        elif qname == "strict.bing.com.":
            ip = "204.79.197.220"
        else:
            ip = "192.0.2.42"
        if query.q.qtype in (QTYPE.A, QTYPE.ANY):
            reply.add_answer(RR(query.q.qname, QTYPE.A, ttl=30, rdata=A(ip)))
        sock.sendto(reply.pack(), self.client_address)


class _DemoUpstream(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        self.queries: list[str] = []
        super().__init__(("127.0.0.1", 0), _DemoUpstreamHandler)


def run_demo(live: bool = False, port: int = 0) -> dict[str, Any]:
    """Chạy kiểm chứng F2 đầu-cuối qua socket UDP/TCP thật và tổng hợp chỉ số đánh giá.

    Kiểm tra trọn bộ 60 tên miền mẫu, miền con `sub.*` và `www.*`, SafeSearch, DoH canary,
    danh sách miễn chặn NT6, truy vấn TCP kèm cache hit, cập nhật chính sách nóng và tính hợp lệ
    của `EventRecord` 7 trường.

    Args:
        live: `True` để dùng upstream DNS thật theo `AgentConfig`; `False` để dùng
            upstream giả lập cục bộ (mặc định: `False`).
        port: Cổng lắng nghe của `DnsProxy`; truyền `0` để cấp cổng ngẫu nhiên (mặc định: `0`).

    Returns:
        Từ điển kết quả gồm số lượng danh mục, thống kê từng nhóm, tỷ lệ chặn, số dương tính
        giả giáo dục, trạng thái từng tiêu chí và cờ tổng hợp `all_passed`.

    Raises:
        OSError: Nếu không đọc được tệp dữ liệu hoặc không mở được socket lắng nghe.
        ValueError: Nếu dữ liệu danh mục hoặc sự kiện phát sinh vi phạm hợp đồng `EventRecord`.
    """
    catalog = load_catalog(DEFAULT_CATALOG_PATH)
    policy = load_default_policy_6_11(DEFAULT_CATALOG_PATH)
    test_items: list[dict[str, Any]] = json.loads(
        DEFAULT_TEST_DOMAINS_PATH.read_text(encoding="utf-8")
    )["domains"]

    decisions: list[tuple[DnsDecision, PolicyPayload]] = []
    events: list[EventRecord] = []

    fake_upstream: _DemoUpstream | None = None
    upstream_thread: threading.Thread | None = None
    if live:
        upstream_addr = (AgentConfig.from_env().upstream_dns, 53)
    else:
        fake_upstream = _DemoUpstream()
        upstream_thread = threading.Thread(target=fake_upstream.serve_forever, daemon=True)
        upstream_thread.start()
        upstream_addr = fake_upstream.server_address

    proxy = DnsProxy(
        policy=policy,
        host="127.0.0.1",
        port=port,
        upstream=upstream_addr,
        catalog=catalog,
        on_decision=lambda dec, pol: decisions.append((dec, pol)),
        on_event=events.append,
        device_id="dev-demo-01",
    )
    proxy.start()

    group_summary: dict[str, dict[str, int]] = {}
    block_targets: list[str] = []
    edu_domains: list[str] = []
    block_root_passed = 0
    block_sub_passed = 0
    edu_fp_root = 0
    edu_fp_sub = 0

    try:
        proxy_host, proxy_port = proxy.address

        # a. Evaluate all 60 domains from test_domains_60.json over real UDP sockets
        for item in test_items:
            domain = item["domain"]
            group = item["group"]
            expected = item["expected_action_6_11"]
            stats = group_summary.setdefault(
                group,
                {
                    "total": 0,
                    "expected_block": 0,
                    "actual_block": 0,
                    "expected_allow": 0,
                    "actual_allow": 0,
                    "matched": 0,
                },
            )
            stats["total"] += 1

            reply = query_dns(domain, host=proxy_host, port=proxy_port, qtype="A")
            is_blocked = reply.header.rcode == RCODE.NXDOMAIN
            is_allowed = reply.header.rcode == RCODE.NOERROR

            if expected == "BLOCK":
                stats["expected_block"] += 1
                block_targets.append(domain)
                if is_blocked:
                    stats["actual_block"] += 1
                    stats["matched"] += 1
                    block_root_passed += 1
                sub_reply = query_dns(f"sub.{domain}", host=proxy_host, port=proxy_port, qtype="A")
                if sub_reply.header.rcode == RCODE.NXDOMAIN:
                    block_sub_passed += 1
            else:
                stats["expected_allow"] += 1
                if is_allowed:
                    stats["actual_allow"] += 1
                    stats["matched"] += 1

            if group == "education":
                edu_domains.append(domain)
                if not is_allowed:
                    edu_fp_root += 1
                edu_sub = query_dns(f"www.{domain}", host=proxy_host, port=proxy_port, qtype="A")
                if edu_sub.header.rcode != RCODE.NOERROR:
                    edu_fp_sub += 1

        # b. SafeSearch checks
        google_a = query_dns("www.google.com", host=proxy_host, port=proxy_port, qtype="A")
        google_cname = query_dns("www.google.com", host=proxy_host, port=proxy_port, qtype="CNAME")
        bing_a = query_dns("www.bing.com", host=proxy_host, port=proxy_port, qtype="A")
        safesearch_ok = (
            google_a.header.rcode == RCODE.NOERROR
            and any(
                rr.rtype == QTYPE.CNAME and str(rr.rdata).lower() == "forcesafesearch.google.com."
                for rr in google_a.rr
            )
            and google_cname.header.rcode == RCODE.NOERROR
            and any(
                rr.rtype == QTYPE.CNAME and str(rr.rdata).lower() == "forcesafesearch.google.com."
                for rr in google_cname.rr
            )
            and bing_a.header.rcode == RCODE.NOERROR
            and any(
                rr.rtype == QTYPE.CNAME and str(rr.rdata).lower() == "strict.bing.com."
                for rr in bing_a.rr
            )
        )

        # c. DoH Canary check
        canary_reply = query_dns("use-application-dns.net", host=proxy_host, port=proxy_port, qtype="A")
        doh_canary_ok = canary_reply.header.rcode == RCODE.NXDOMAIN

        # d. NT6 Emergency Allowlist check
        nt6_111 = query_dns("tongdai111.vn", host=proxy_host, port=proxy_port, qtype="A")
        nt6_moet = query_dns("moet.gov.vn", host=proxy_host, port=proxy_port, qtype="A")
        nt6_ok = nt6_111.header.rcode == RCODE.NOERROR and nt6_moet.header.rcode == RCODE.NOERROR

        # e. TCP + Cache Hit + Live Policy Update check
        tcp_first = query_dns("roblox.com", host=proxy_host, port=proxy_port, qtype="A", tcp=True)
        count_after_first = fake_upstream.queries.count("roblox.com.") if fake_upstream else 0
        tcp_cached = query_dns("roblox.com", host=proxy_host, port=proxy_port, qtype="A", tcp=True)
        count_after_second = fake_upstream.queries.count("roblox.com.") if fake_upstream else 0

        updated_policy = load_default_policy_6_11(DEFAULT_CATALOG_PATH)
        updated_policy.policy_version += 1
        updated_policy.blocked_categories.append(ContentCategory.GAMING.value)
        proxy.update_policy(updated_policy)

        after_reload = query_dns("roblox.com", host=proxy_host, port=proxy_port, qtype="A", tcp=True)
        cache_hit_ok = True if live else (count_after_first == 1 and count_after_second == 1)
        tcp_cache_reload_ok = (
            tcp_first.header.rcode == RCODE.NOERROR
            and tcp_cached.header.rcode == RCODE.NOERROR
            and cache_hit_ok
            and after_reload.header.rcode == RCODE.NXDOMAIN
        )
    finally:
        proxy.stop()
        if fake_upstream is not None:
            fake_upstream.shutdown()
            fake_upstream.server_close()
        if upstream_thread is not None:
            upstream_thread.join(timeout=2)

    events_valid = bool(events)
    for event in events:
        event.validate_strict()
        if len(vars(event)) != 7:
            events_valid = False

    block_total = len(block_targets)
    edu_total = len(edu_domains)
    block_rate_root = block_root_passed / block_total if block_total else 0.0
    block_rate_sub = block_sub_passed / block_total if block_total else 0.0

    sample_decisions: list[dict[str, str]] = []
    seen_actions: set[str] = set()
    for dec, _ in decisions:
        key = f"{dec.action}:{dec.category}"
        if key in seen_actions:
            continue
        if dec.action in ("BLOCK", "SAFESEARCH_REDIRECT") or dec.reason == "NT6 Emergency Allowlist":
            seen_actions.add(key)
            sample_decisions.append(
                {
                    "action": dec.action,
                    "subject": dec.matched_domain,
                    "category": dec.category,
                    "reason": dec.reason,
                    "set_by": dec.set_by,
                }
            )
        if len(sample_decisions) >= 5:
            break

    all_passed = (
        len(catalog) >= 200
        and len(test_items) == 60
        and block_rate_root >= 0.95
        and block_rate_sub >= 0.95
        and edu_fp_root == 0
        and edu_fp_sub == 0
        and safesearch_ok
        and doh_canary_ok
        and nt6_ok
        and tcp_cache_reload_ok
        and events_valid
    )

    return {
        "catalog_count": len(catalog),
        "total_test_domains": len(test_items),
        "group_summary": group_summary,
        "block_targets_total": block_total,
        "block_root_passed": block_root_passed,
        "block_sub_passed": block_sub_passed,
        "block_rate_root": block_rate_root,
        "block_rate_sub": block_rate_sub,
        "edu_total": edu_total,
        "edu_fp_root": edu_fp_root,
        "edu_fp_sub": edu_fp_sub,
        "safesearch_ok": safesearch_ok,
        "doh_canary_ok": doh_canary_ok,
        "nt6_ok": nt6_ok,
        "tcp_cache_reload_ok": tcp_cache_reload_ok,
        "events_valid": events_valid,
        "events_count": len(events),
        "sample_decisions": sample_decisions,
        "all_passed": all_passed,
    }


def print_report(summary: dict[str, Any]) -> None:
    """In báo cáo kiểm chứng F2/NT4/NT6 dạng bảng tiếng Việt ra thiết bị xuất chuẩn.

    Args:
        summary: Từ điển kết quả trả về từ `run_demo()`.
    """
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    print("=== DEMO F2 DNS PROXY (OGK - TV1) ===")
    print(f"Danh mục nội dung (catalog_200.json): {summary['catalog_count']} tên miền")
    print(f"Bộ kiểm thử (test_domains_60.json): {summary['total_test_domains']} tên miền")
    print()
    print(f"{'Nhóm':<24} | {'Tổng':>4} | {'Kỳ vọng':>10} | {'Khớp':>6}")
    print("-" * 55)
    for group, stats in summary["group_summary"].items():
        expected_label = f"BLOCK({stats['expected_block']})" if stats["expected_block"] else f"ALLOW({stats['expected_allow']})"
        print(f"{group:<24} | {stats['total']:>4} | {expected_label:>10} | {stats['matched']:>2}/{stats['total']:<3}")

    print()
    print(
        f"- Tỷ lệ chặn miền gốc: {summary['block_root_passed']}/{summary['block_targets_total']} "
        f"({summary['block_rate_root'] * 100:.1f}%) [Yêu cầu >= 95%]"
    )
    print(
        f"- Tỷ lệ chặn miền con (sub.*): {summary['block_sub_passed']}/{summary['block_targets_total']} "
        f"({summary['block_rate_sub'] * 100:.1f}%) [Yêu cầu >= 95%]"
    )
    print(
        f"- Dương tính giả giáo dục (gốc / www.*): "
        f"{summary['edu_fp_root']}/{summary['edu_total']} / {summary['edu_fp_sub']}/{summary['edu_total']} [Yêu cầu 0]"
    )
    print(f"- SafeSearch (Google & Bing): {'PASS' if summary['safesearch_ok'] else 'FAIL'}")
    print(f"- DoH Canary (NXDOMAIN): {'PASS' if summary['doh_canary_ok'] else 'FAIL'}")
    print(f"- NT6 Miễn chặn khẩn cấp (111, moet.gov.vn): {'PASS' if summary['nt6_ok'] else 'FAIL'}")
    print(f"- TCP + Cache hit + Cập nhật chính sách nóng: {'PASS' if summary['tcp_cache_reload_ok'] else 'FAIL'}")
    print(
        f"- EventRecord chuẩn 7 trường F3: "
        f"{'PASS' if summary['events_valid'] else 'FAIL'} ({summary['events_count']} sự kiện)"
    )

    if summary["sample_decisions"]:
        print("\nMẫu lý do minh bạch (NT4):")
        for sample in summary["sample_decisions"]:
            print(
                f"  * [{sample['action']}] {sample['subject']} ({sample['category']}) "
                f"— {sample['reason']} | Đặt bởi: {sample['set_by']}"
            )

    print(f"\nKẾT LUẬN TỔNG: {'PASS' if summary['all_passed'] else 'FAIL'}")


def main(argv: list[str] | None = None) -> None:
    """Điểm vào dòng lệnh chạy kịch bản kiểm chứng F2 và thoát với mã trạng thái tương ứng.

    Args:
        argv: Danh sách tham số dòng lệnh; truyền `None` để đọc từ `sys.argv`.

    Raises:
        SystemExit: Luôn kết thúc tiến trình với mã `0` khi đạt mọi tiêu chí và `1` khi có lỗi.
    """
    parser = argparse.ArgumentParser(description="Run end-to-end F2 DNS proxy demo")
    parser.add_argument("--live", action="store_true", help="Use real configured upstream DNS instead of local fake upstream")
    parser.add_argument("--port", type=int, default=0, help="Proxy listen port (default: 0 for ephemeral)")
    args = parser.parse_args(argv)

    summary = run_demo(live=args.live, port=args.port)
    print_report(summary)
    raise SystemExit(0 if summary["all_passed"] else 1)


if __name__ == "__main__":
    main()
