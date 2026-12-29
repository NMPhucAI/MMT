"""
Bộ quyết định lọc DNS cốt lõi (TV1 mở rộng thêm UDP/TCP listener cổng 127.0.0.1:53 bằng `dnslib`).
Đảm bảo đầy đủ:
- NT6: Danh sách miễn chặn vĩnh viễn có độ ưu tiên cao nhất (111, cổng trường học, dịch vụ khẩn cấp).
- F2: Khớp chính xác tên miền gốc và toàn bộ tên miền con (subdomain).
- F2: Cưỡng chế SafeSearch (ánh xạ sang IP/CNAME an toàn) & trả NXDOMAIN cho tên miền DoH canary.
"""

from __future__ import annotations

from dataclasses import dataclass
import functools
import json
from pathlib import Path
from typing import Any

from agent.shared.contracts import ContentCategory, PERMANENT_EMERGENCY_ALLOWLIST, PolicyPayload


DEFAULT_CATALOG_PATH: Path = Path(__file__).resolve().with_name("catalog_200.json")
DEFAULT_TEST_DOMAINS_PATH: Path = Path(__file__).resolve().with_name("test_domains_60.json")

VALID_CONTENT_CATEGORIES: frozenset[str] = frozenset(item.value for item in ContentCategory)

CATEGORY_BLOCK_REASONS: dict[str, str] = {
    ContentCategory.EDUCATION.value: "Trang web thuộc nhóm Giáo dục đang bị tạm hạn chế bởi phụ huynh.",
    ContentCategory.ENTERTAINMENT.value: "Trang web thuộc nhóm Giải trí đang bị hạn chế theo chính sách gia đình.",
    ContentCategory.SOCIAL.value: "Mạng xã hội bị hạn chế theo chính sách an toàn cho trẻ 6–11 tuổi.",
    ContentCategory.GAMING.value: "Trò chơi trực tuyến đang bị hạn chế theo chính sách gia đình.",
    ContentCategory.INAPPROPRIATE.value: "Trang web thuộc nhóm không phù hợp với lứa tuổi tiểu học (6–11 tuổi).",
    ContentCategory.UNCLASSIFIED.value: "Trang web chưa được phân loại nên đang bị hạn chế theo chính sách gia đình.",
}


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
    """Kết quả đánh giá một truy vấn DNS theo chính sách hiện hành.

    Attributes:
        action: Hành động áp dụng ("ALLOW", "BLOCK", "NXDOMAIN_CANARY" hoặc
            "SAFESEARCH_REDIRECT").
        matched_domain: Tên miền cấp 2 hoặc miền gốc dùng làm `EventRecord.subject`.
        reason: Lý do minh bạch hiển thị cho trẻ khi bị chặn hoặc chuyển hướng.
        set_by: Người hoặc hệ thống đặt ra luật áp dụng.
        redirect_target: Tên miền đích khi `action` là "SAFESEARCH_REDIRECT".
        category: Nhóm nội dung phân loại theo `ContentCategory` hoặc "doh".
    """

    action: str          # "ALLOW" | "BLOCK" | "NXDOMAIN_CANARY" | "SAFESEARCH_REDIRECT"
    matched_domain: str  # Tên miền cấp 2/gốc để ghi vào EventRecord.subject (NT2/F3)
    reason: str = ""
    set_by: str = ""
    redirect_target: str = ""
    category: str = ""


def normalize_domain(qname: str) -> str:
    """Chuẩn hóa tên miền truy vấn DNS về chữ thường, bỏ khoảng trắng và dấu chấm cuối.

    Args:
        qname: Chuỗi tên miền thô cần chuẩn hóa.

    Returns:
        Tên miền đã chuẩn hóa (có thể là chuỗi rỗng nếu đầu vào rỗng).
    """
    return qname.strip().rstrip(".").lower()


def normalize_catalog(catalog: dict[str, str]) -> dict[str, str]:
    """Chuẩn hóa khóa tên miền và tên nhóm nội dung cho bảng tra cứu danh mục.

    Args:
        catalog: Từ điển ánh xạ tên miền sang tên nhóm nội dung chưa chuẩn hóa.

    Returns:
        Từ điển mới với tên miền và tên nhóm đã chuẩn hóa về chữ thường, bỏ mục tên miền rỗng.
    """
    return {
        norm_domain: str(category).strip().lower()
        for domain, category in catalog.items()
        if (norm_domain := normalize_domain(domain))
    }


def load_catalog_data(path: Path | str | None = None) -> dict[str, Any]:
    """Đọc toàn bộ nội dung tệp JSON danh mục tên miền F2.

    Args:
        path: Đường dẫn tới tệp JSON danh mục (mặc định: `DEFAULT_CATALOG_PATH`).

    Returns:
        Đối tượng từ điển đọc từ tệp JSON danh mục.

    Raises:
        OSError: Nếu không thể đọc tệp tại đường dẫn đã chỉ định.
        json.JSONDecodeError: Nếu nội dung tệp không phải JSON hợp lệ.
        ValueError: Nếu gốc JSON không phải đối tượng (dict).
    """
    target = Path(path) if path is not None else DEFAULT_CATALOG_PATH
    data = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Catalog file must contain a JSON object: {target}")
    return data


def load_catalog(path: Path | str | None = None) -> dict[str, str]:
    """Nạp bảng ánh xạ tên miền sang nhóm nội dung từ tệp danh mục JSON.

    Hỗ trợ cả cấu trúc có danh sách `entries` (như `catalog_200.json`) và từ điển phẳng.

    Args:
        path: Đường dẫn tới tệp JSON danh mục (mặc định: `DEFAULT_CATALOG_PATH`).

    Returns:
        Từ điển ánh xạ tên miền đã chuẩn hóa sang mã nhóm thuộc `ContentCategory`.

    Raises:
        OSError: Nếu không thể đọc tệp danh mục.
        json.JSONDecodeError: Nếu tệp JSON sai cú pháp.
        ValueError: Nếu cấu trúc mục không phải dict hoặc chứa nhóm nội dung không hợp lệ.
    """
    data = load_catalog_data(path)
    entries = data.get("entries")
    raw_items: list[tuple[str, str]]
    if isinstance(entries, list):
        raw_items = []
        for item in entries:
            if not isinstance(item, dict):
                raise ValueError("Catalog entry must be a JSON object")
            raw_items.append((str(item.get("domain", "")), str(item.get("category", ""))))
    else:
        raw_items = [(str(domain), str(category)) for domain, category in data.items()]

    catalog: dict[str, str] = {}
    for domain, category in raw_items:
        norm_domain = normalize_domain(domain)
        norm_category = str(category).strip().lower()
        if not norm_domain:
            continue
        if norm_category not in VALID_CONTENT_CATEGORIES:
            raise ValueError(f"Invalid content category '{category}' for domain '{domain}'")
        catalog[norm_domain] = norm_category
    return catalog


@functools.lru_cache(maxsize=1)
def _load_default_catalog_cached() -> dict[str, str]:
    return load_catalog(DEFAULT_CATALOG_PATH)


def load_default_catalog() -> dict[str, str]:
    """Trả về bản sao bảng danh mục mặc định hơn 200 tên miền.

    Dùng bộ nhớ đệm nội bộ để tránh đọc đĩa lặp lại và trả bản sao để tránh đột biến ngoài ý muốn.

    Returns:
        Bản sao từ điển ánh xạ tên miền sang nhóm nội dung từ `DEFAULT_CATALOG_PATH`.

    Raises:
        OSError: Nếu tệp danh mục mặc định không tồn tại hoặc không đọc được.
        ValueError: Nếu dữ liệu danh mục mặc định không hợp lệ.
    """
    return dict(_load_default_catalog_cached())


def load_default_policy_6_11(
    path: Path | str | None = None,
    *,
    policy_id: str = "pol-default-6-11",
    policy_version: int = 1,
    child_id: str = "child-default-6-11",
    child_display_name: str = "Trẻ 6–11 tuổi",
    issued_at_iso: str = "2026-12-07T00:00:00Z",
) -> PolicyPayload:
    """Dựng đối tượng `PolicyPayload` mặc định cho nhóm trẻ 6-11 tuổi từ tệp danh mục.

    Args:
        path: Đường dẫn tới tệp JSON danh mục chứa mục `default_policy_6_11`
            (mặc định: `DEFAULT_CATALOG_PATH`).
        policy_id: Mã định danh chính sách (mặc định: `"pol-default-6-11"`).
        policy_version: Số phiên bản chính sách (mặc định: `1`).
        child_id: Mã định danh hồ sơ trẻ (mặc định: `"child-default-6-11"`).
        child_display_name: Tên hiển thị của trẻ (mặc định: `"Trẻ 6–11 tuổi"`).
        issued_at_iso: Thời điểm phát hành chuẩn ISO-8601 UTC.

    Returns:
        Đối tượng `PolicyPayload` đã điền hạn mức, SafeSearch, DoH và nhóm bị chặn mặc định.

    Raises:
        OSError: Nếu không đọc được tệp danh mục.
        ValueError: Nếu tệp danh mục thiếu trường `default_policy_6_11` hợp lệ.
    """
    data = load_catalog_data(path)
    defaults = data.get("default_policy_6_11")
    if not isinstance(defaults, dict):
        raise ValueError("Catalog JSON is missing 'default_policy_6_11' section")

    return PolicyPayload(
        policy_id=policy_id,
        policy_version=policy_version,
        child_id=child_id,
        child_display_name=child_display_name,
        issued_at_iso=issued_at_iso,
        weekday_quota_min=int(defaults.get("weekday_quota_min", 90)),
        weekend_quota_min=int(defaults.get("weekend_quota_min", 120)),
        category_budgets_min={
            str(k): int(v) for k, v in defaults.get("category_budgets_min", {"gaming": 45}).items()
        },
        enforce_safesearch=bool(defaults.get("enforce_safesearch", True)),
        block_doh_endpoints=bool(defaults.get("block_doh_endpoints", True)),
        emergency_allow_domains=[str(d) for d in defaults.get("emergency_allow_domains", [])],
        blocked_categories=[str(c) for c in defaults.get("blocked_categories", [])],
    )


def domain_matches(queried: str, rule_domain: str) -> bool:
    """Kiểm tra tên miền truy vấn có khớp tên miền quy tắc hoặc mọi tên miền con của nó.

    Args:
        queried: Tên miền đang được truy vấn.
        rule_domain: Tên miền gốc trong quy tắc đối chiếu.

    Returns:
        `True` nếu `queried` trùng `rule_domain` hoặc là tên miền con hợp lệ
        (ví dụ `sub.a.example` khớp `a.example`, còn `bada.example` không khớp);
        ngược lại `False`.
    """
    q = normalize_domain(queried)
    r = normalize_domain(rule_domain)
    return q == r or q.endswith("." + r)


def extract_registrable_subject(queried: str) -> str:
    """Rút gọn tên miền về miền gốc cấp 2 hoặc 3 để ghi nhận sự kiện F3.

    Hạn chế lộ tên miền con nhạy cảm và hỗ trợ hậu tố hai tầng phổ biến tại Việt Nam
    như `.edu.vn`, `.gov.vn`, `.com.vn`.

    Args:
        queried: Tên miền đầy đủ cần rút gọn.

    Returns:
        Chuỗi tên miền gốc dùng cho `EventRecord.subject`.
    """
    parts = normalize_domain(queried).split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    # Hỗ trợ hậu tố 2 tầng phổ biến tại Việt Nam (.edu.vn, .gov.vn, .com.vn, .org.vn)
    if len(parts) >= 3 and parts[-1] == "vn" and parts[-2] in {"edu", "gov", "com", "org", "net", "ac"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


class DnsPolicyEvaluator:
    """Lõi đánh giá truy vấn DNS độc lập dùng trong DNS Proxy và kiểm thử đơn vị."""

    def __init__(self, policy: PolicyPayload, catalog: dict[str, str] | None = None) -> None:
        """Khởi tạo bộ đánh giá chính sách DNS.

        Args:
            policy: Chính sách lọc đang có hiệu lực cho hồ sơ trẻ.
            catalog: Bảng ánh xạ tên miền sang nhóm nội dung; truyền `None` để nạp
                tự động từ `DEFAULT_CATALOG_PATH`, hoặc `{}` để tắt phân loại danh mục.
        """
        self.policy = policy
        raw_catalog = load_default_catalog() if catalog is None else catalog
        self.catalog = normalize_catalog(raw_catalog)

    def classify(self, qname: str) -> str:
        """Phân loại tên miền theo danh mục nội dung F2, ưu tiên hậu tố cụ thể nhất.

        Args:
            qname: Tên miền cần phân loại.

        Returns:
            Tên nhóm nội dung thuộc `ContentCategory` (mặc định `"unclassified"` nếu không khớp).
        """
        norm = normalize_domain(qname)
        if not norm:
            return ContentCategory.UNCLASSIFIED.value
        parts = norm.split(".")
        for idx in range(len(parts)):
            candidate = ".".join(parts[idx:])
            if candidate in self.catalog:
                return self.catalog[candidate]
        return ContentCategory.UNCLASSIFIED.value

    def evaluate(self, qname: str) -> DnsDecision:
        """Đánh giá một truy vấn DNS theo thứ tự ưu tiên từ cao xuống thấp.

        Thứ tự xét duyệt: miễn chặn khẩn cấp NT6 -> DoH canary và điểm cuối DoH ->
        cưỡng chế SafeSearch -> quy tắc tên miền tường minh (`domain_rules`) ->
        nhóm nội dung bị chặn (`blocked_categories`) -> cho phép mặc định.

        Args:
            qname: Tên miền nhận được từ gói truy vấn DNS.

        Returns:
            Đối tượng `DnsDecision` chứa hành động, miền rút gọn, lý do và nhóm nội dung.
        """
        norm = normalize_domain(qname)
        subject = extract_registrable_subject(norm)

        # 1. NT6: Ưu tiên tuyệt đối danh sách miễn chặn khẩn cấp & trường học
        allowlist = set(PERMANENT_EMERGENCY_ALLOWLIST) | set(self.policy.emergency_allow_domains)
        for safe_dom in allowlist:
            if domain_matches(norm, safe_dom):
                return DnsDecision(
                    action="ALLOW",
                    matched_domain=subject,
                    reason="NT6 Emergency Allowlist",
                    category=self.classify(norm),
                )

        # 2. F2 (NÊN CÓ): Chống vượt rào bằng DNS-over-HTTPS (DoH)
        if self.policy.dns_filtering and self.policy.block_doh_endpoints:
            if norm in DOH_CANARY_DOMAINS:
                return DnsDecision(
                    action="NXDOMAIN_CANARY",
                    matched_domain=subject,
                    reason="Vô hiệu hóa DoH tự động qua miền canary",
                    set_by="Hệ thống bảo vệ DNS",
                    category="doh",
                )
            for doh_host in COMMON_DOH_ENDPOINTS:
                if domain_matches(norm, doh_host):
                    return DnsDecision(
                        action="BLOCK",
                        matched_domain=subject,
                        reason="Chặn máy chủ DNS-over-HTTPS để đảm bảo bộ lọc an toàn hoạt động.",
                        set_by="Hệ thống bảo vệ DNS",
                        category="doh",
                    )

        # 3. F2 (BẮT BUỘC): Cưỡng chế SafeSearch
        if self.policy.enforce_safesearch and norm in SAFESEARCH_CNAME_TARGETS:
            return DnsDecision(
                action="SAFESEARCH_REDIRECT",
                matched_domain=subject,
                reason="Bật chế độ Tìm kiếm An toàn (SafeSearch) cho trẻ em.",
                set_by="Chính sách an toàn mặc định",
                redirect_target=SAFESEARCH_CNAME_TARGETS[norm],
                category=self.classify(norm),
            )

        if not self.policy.dns_filtering:
            return DnsDecision(action="ALLOW", matched_domain=subject, category=self.classify(norm))

        # 4. Đối chiếu danh sách quy tắc tên miền cụ thể (ưu tiên rule cụ thể hơn category)
        for rule in self.policy.domain_rules:
            rule_dom = rule["domain"]
            if domain_matches(norm, rule_dom):
                rule_cat = str(rule.get("category") or self.classify(norm))
                if rule.get("allowed", False):
                    return DnsDecision(action="ALLOW", matched_domain=subject, category=rule_cat)
                return DnsDecision(
                    action="BLOCK",
                    matched_domain=subject,
                    reason=rule.get("reason", "Trang web nằm trong danh sách hạn chế của gia đình."),
                    set_by=rule.get("set_by", "Phụ huynh"),
                    category=rule_cat,
                )

        # 5. Đối chiếu danh mục F2 (catalog_200.json)
        category = self.classify(norm)
        if category in self.policy.blocked_categories:
            return DnsDecision(
                action="BLOCK",
                matched_domain=subject,
                reason=CATEGORY_BLOCK_REASONS.get(category, "Trang web thuộc nhóm nội dung bị hạn chế."),
                set_by="Chính sách gia đình",
                category=category,
            )
        return DnsDecision(action="ALLOW", matched_domain=subject, category=category)
