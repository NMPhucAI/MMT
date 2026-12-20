"""Tiện ích sinh chứng chỉ TLS tự ký ECDSA P-256 cho OGK-Server (hỗ trợ pinning SHA-256)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


@dataclass(frozen=True)
class GeneratedCertInfo:
    """Thông tin chứng chỉ TLS đã sinh ra đĩa kèm mã ghim SHA-256 DER."""

    cert_path: Path
    key_path: Path
    sha256_der_hex: str
    san_ips: tuple[str, ...]
    san_dns: tuple[str, ...]


def generate_server_tls_cert(
    output_dir: Path,
    *,
    common_name: str = "ogk-server.local",
    san_ips: tuple[str, ...] = ("127.0.0.1",),
    san_dns: tuple[str, ...] = ("localhost",),
    valid_days: int = 365,
) -> GeneratedCertInfo:
    """Sinh cặp `server.crt` và `server.key` ECDSA P-256 kèm SAN IP/DNS và SERVER_AUTH."""
    if valid_days < 1:
        raise ValueError("valid_days phải >= 1.")

    output_dir.mkdir(parents=True, exist_ok=True)
    private_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])

    san_entries: list[x509.GeneralName] = [
        x509.IPAddress(ipaddress.ip_address(ip_text)) for ip_text in san_ips
    ]
    san_entries.extend(x509.DNSName(dns_name) for dns_name in san_dns)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
    )
    if san_entries:
        builder = builder.add_extension(x509.SubjectAlternativeName(san_entries), critical=False)

    cert = builder.sign(private_key=private_key, algorithm=hashes.SHA256())
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    cert_path = output_dir / "server.crt"
    key_path = output_dir / "server.key"
    cert_path.write_bytes(cert_pem)
    key_path.write_bytes(key_pem)

    sha256_der_hex = hashlib.sha256(cert_der).hexdigest()
    return GeneratedCertInfo(
        cert_path=cert_path,
        key_path=key_path,
        sha256_der_hex=sha256_der_hex,
        san_ips=tuple(san_ips),
        san_dns=tuple(san_dns),
    )


def main(argv: list[str] | None = None) -> None:
    """Điểm vào CLI sinh chứng chỉ TLS tự ký cho OGK-Server."""
    parser = argparse.ArgumentParser(description="Sinh chứng chỉ TLS tự ký ECDSA P-256 cho OGK-Server.")
    parser.add_argument("--output-dir", default="server/certs", help="Thư mục lưu server.crt và server.key")
    parser.add_argument("--cn", default="ogk-server.local", help="Common Name của chứng chỉ")
    parser.add_argument("--san-ip", action="append", default=None, help="Địa chỉ IP SAN (có thể lặp)")
    parser.add_argument("--san-dns", action="append", default=None, help="Tên miền DNS SAN (có thể lặp)")
    parser.add_argument("--valid-days", type=int, default=365, help="Số ngày hiệu lực")
    args = parser.parse_args(argv)

    san_ips = tuple(args.san_ip) if args.san_ip else ("127.0.0.1",)
    san_dns = tuple(args.san_dns) if args.san_dns else ("localhost",)
    info = generate_server_tls_cert(
        Path(args.output_dir),
        common_name=args.cn,
        san_ips=san_ips,
        san_dns=san_dns,
        valid_days=args.valid_days,
    )
    print(f"Đã tạo chứng chỉ: {info.cert_path}")
    print(f"Đã tạo khóa riêng: {info.key_path}")
    print(f"SHA-256 DER Pin: {info.sha256_der_hex}")


if __name__ == "__main__":
    main()
