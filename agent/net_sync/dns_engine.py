"""
Bộ quyết định lọc DNS cốt lõi (TV1 mở rộng thêm UDP/TCP listener cổng 127.0.0.1:53 bằng `dnslib`).
Đảm bảo đầy đủ:
- NT6: Danh sách miễn chặn vĩnh viễn có độ ưu tiên cao nhất (111, cổng trường học, dịch vụ khẩn cấp).
- F2: Khớp chính xác tên miền gốc và toàn bộ tên miền con (subdomain).
- F2: Cưỡng chế SafeSearch (ánh xạ sang IP/CNAME an toàn) & trả NXDOMAIN cho tên miền DoH canary.
"""

from __future__ import annotations

from dataclasses import dataclass
from agent.shared.contracts import PERMANENT_EMERGENCY_ALLOWLIST, PolicyPayload


# Các tên miền canary và điểm cuối DoH phổ biến cần xử lý (F2 - NÊN CÓ)
DOH_CANARY_DOMAINS: frozenset[str] = frozenset({
    "use-application-dns.net",      # Firefox DoH canary -> trả NXDOMAIN để trình duyệt tắt DoH
    "mask.icloud.com",
    "mask-h2.icloud.com",
})

COMMON_DOH_ENDPOINTS: frozenset[str] = frozenset({
    "dns.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "dns.quad9.net",
    "doh.opendns.com",
})

# Ánh xạ SafeSearch mẫu cho công cụ tìm kiếm (F2 - BẮT BUỘC)
SAFESEARCH_CNAME_TARGETS: dict[str, str] = {
    "www.google.com": "forcesafesearch.google.com",
    "google.com": "forcesafesearch.google.com",
    "www.bing.com": "strict.bing.com",
}


@dataclass(frozen=True)
class DnsDecision:
    action: str          # "ALLOW" | "BLOCK" | "NXDOMAIN_CANARY" | "SAFESEARCH_REDIRECT"
    matched_domain: str  # Tên miền cấp 2/gốc để ghi vào EventRecord.subject (NT2/F3)
    reason: str = ""
    set_by: str = ""
    redirect_target: str = ""


def normalize_domain(qname: str) -> str:
    return qname.strip().rstrip(".").lower()


def domain_matches(queried: str, rule_domain: str) -> bool:
    """Khớp đúng tên miền hoặc mọi tên miền con (vd sub.a.example khớp a.example, nhưng badexample không khớp)."""
    q = normalize_domain(queried)
    r = normalize_domain(rule_domain)
    return q == r or q.endswith("." + r)


def extract_registrable_subject(queried: str) -> str:
    """Rút gọn về miền gốc để ghi sự kiện F3 (không lưu URL, hạn chế lộ subdomain nhạy cảm)."""
    parts = normalize_domain(queried).split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    # Hỗ trợ hậu tố 2 tầng phổ biến tại Việt Nam (.edu.vn, .gov.vn, .com.vn, .org.vn)
    if len(parts) >= 3 and parts[-1] == "vn" and parts[-2] in {"edu", "gov", "com", "org", "net", "ac"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


class DnsPolicyEvaluator:
    """Lõi đánh giá truy vấn DNS độc lập — TV1 dùng trực tiếp trong UDP/TCP DNS Proxy và Unit Test."""

    def __init__(self, policy: PolicyPayload) -> None:
        self.policy = policy

    def evaluate(self, qname: str) -> DnsDecision:
        norm = normalize_domain(qname)
        subject = extract_registrable_subject(norm)

        # 1. NT6: Ưu tiên tuyệt đối danh sách miễn chặn khẩn cấp & trường học
        allowlist = set(PERMANENT_EMERGENCY_ALLOWLIST) | set(self.policy.emergency_allow_domains)
        for safe_dom in allowlist:
            if domain_matches(norm, safe_dom):
                return DnsDecision(action="ALLOW", matched_domain=subject, reason="NT6 Emergency Allowlist")

        # 2. F2 (NÊN CÓ): Chống vượt rào bằng DNS-over-HTTPS (DoH)
        if self.policy.block_doh_endpoints:
            if norm in DOH_CANARY_DOMAINS:
                return DnsDecision(
                    action="NXDOMAIN_CANARY",
                    matched_domain=subject,
                    reason="Vô hiệu hóa DoH tự động qua miền canary",
                    set_by="Hệ thống bảo vệ DNS",
                )
            for doh_host in COMMON_DOH_ENDPOINTS:
                if domain_matches(norm, doh_host):
                    return DnsDecision(
                        action="BLOCK",
                        matched_domain=subject,
                        reason="Chặn máy chủ DNS-over-HTTPS để đảm bảo bộ lọc an toàn hoạt động.",
                        set_by="Hệ thống bảo vệ DNS",
                    )

        # 3. F2 (BẮT BUỘC): Cưỡng chế SafeSearch
        if self.policy.enforce_safesearch and norm in SAFESEARCH_CNAME_TARGETS:
            return DnsDecision(
                action="SAFESEARCH_REDIRECT",
                matched_domain=subject,
                reason="Bật chế độ Tìm kiếm An toàn (SafeSearch) cho trẻ em.",
                set_by="Chính sách an toàn mặc định",
                redirect_target=SAFESEARCH_CNAME_TARGETS[norm],
            )

        # 4. Đối chiếu danh sách quy tắc tên miền cụ thể (ưu tiên rule cụ thể hơn category)
        for rule in self.policy.domain_rules:
            rule_dom = rule["domain"]
            if domain_matches(norm, rule_dom):
                if rule.get("allowed", False):
                    return DnsDecision(action="ALLOW", matched_domain=subject)
                return DnsDecision(
                    action="BLOCK",
                    matched_domain=subject,
                    reason=rule.get("reason", "Trang web nằm trong danh sách hạn chế của gia đình."),
                    set_by=rule.get("set_by", "Phụ huynh"),
                )

        return DnsDecision(action="ALLOW", matched_domain=subject)
