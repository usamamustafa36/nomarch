"""mTLS certificate enrollment for agents."""

from __future__ import annotations

import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def generate_agent_cert(
    agent_id: str,
    org_id: str,
    cert_dir: Path,
    ca_cert_path: Path | None = None,
    ca_key_path: Path | None = None,
) -> tuple[Path, Path]:
    """
    Generate or enroll an agent client certificate for mTLS.

    In production, the CA signs CSR submitted during enrollment.
    This dev helper generates a self-signed cert for local testing.
    """
    cert_dir.mkdir(parents=True, exist_ok=True)
    key_path = cert_dir / f"{agent_id}.key"
    cert_path = cert_dir / f"{agent_id}.crt"

    if key_path.exists() and cert_path.exists():
        return cert_path, key_path

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org_id),
            x509.NameAttribute(NameOID.COMMON_NAME, f"agent-{agent_id}"),
        ]
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(f"agent-{agent_id}")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    return cert_path, key_path


def get_httpx_mtls_context(cert_path: Path, key_path: Path) -> tuple[str, str]:
    """Return cert tuple for httpx client."""
    return (str(cert_path), str(key_path))
