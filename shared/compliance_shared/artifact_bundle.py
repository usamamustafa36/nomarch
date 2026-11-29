"""Immutable signed artifact bundles (Brief Part II §13).

A YAML-only checksum is insufficient: it does not cover the executable content,
the owning tenant, the evaluator contract, or the validator that admitted it, and
it carries no replay resistance. This module defines the canonical bundle that
the agent verifies immediately before execution.

The combined digest covers EVERY decision-relevant field, so changing the script,
the owner, the schema, the output contract, or the admitting validator version
all produce a different digest and force redispatch.

Signature: Ed25519.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

__all__ = [
    "ArtifactBundle", "BundleVerificationError", "ReplayDetected",
    "sign_bundle", "verify_bundle", "generate_signing_key", "ReplayGuard",
]


class BundleVerificationError(Exception):
    """Raised when a bundle fails any verification step."""


class ReplayDetected(BundleVerificationError):
    """Raised when a nonce has already been seen."""


@dataclass(frozen=True)
class ArtifactBundle:
    # identity
    artifact_id: str
    version: str
    tenant: str
    # content
    policy_yaml: str
    powershell_script: str
    template_id: str
    # contracts
    schema_version: str
    output_contract: dict[str, Any]
    evaluator_id: str
    # provenance
    validator_id: str
    validator_version: str
    admission_profile: str
    generator: str
    # targeting and freshness
    assignment_id: str
    target_agent_id: str
    issued_at: str
    expires_at: str
    nonce: str
    # derived
    source_sha256: str = ""
    compiled_sha256: str = ""

    def canonical_bytes(self) -> bytes:
        """Deterministic serialisation — the exact bytes that get signed."""
        payload = {k: v for k, v in asdict(self).items() if k != "signature"}
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()

    def combined_digest(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    def is_expired(self, *, now: datetime | None = None) -> bool:
        now = now or datetime.now(timezone.utc)
        return now >= datetime.fromisoformat(self.expires_at)


@dataclass(frozen=True)
class SignedBundle:
    bundle: ArtifactBundle
    signature: str          # base64
    public_key: str         # base64 raw
    digest: str

    def to_json(self) -> str:
        return json.dumps(
            {"bundle": asdict(self.bundle), "signature": self.signature,
             "public_key": self.public_key, "digest": self.digest},
            sort_keys=True, indent=2,
        )


def generate_signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def _pub_b64(key: Ed25519PublicKey) -> str:
    raw = key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode()


def make_bundle(
    *,
    artifact_id: str,
    version: str,
    tenant: str,
    policy_yaml: str,
    powershell_script: str,
    template_id: str,
    evaluator_id: str,
    output_contract: dict[str, Any],
    assignment_id: str,
    target_agent_id: str,
    validator_id: str = "ast_admit",
    validator_version: str = "1.1.0",
    admission_profile: str = "probe",
    generator: str = "unspecified",
    schema_version: str = "1.0",
    ttl: timedelta = timedelta(hours=24),
) -> ArtifactBundle:
    now = datetime.now(timezone.utc)
    return ArtifactBundle(
        artifact_id=artifact_id, version=version, tenant=tenant,
        policy_yaml=policy_yaml, powershell_script=powershell_script,
        template_id=template_id, schema_version=schema_version,
        output_contract=output_contract, evaluator_id=evaluator_id,
        validator_id=validator_id, validator_version=validator_version,
        admission_profile=admission_profile, generator=generator,
        assignment_id=assignment_id, target_agent_id=target_agent_id,
        issued_at=now.isoformat(), expires_at=(now + ttl).isoformat(),
        nonce=secrets.token_hex(16),
        source_sha256=hashlib.sha256(policy_yaml.encode()).hexdigest(),
        compiled_sha256=hashlib.sha256(powershell_script.encode()).hexdigest(),
    )


def sign_bundle(bundle: ArtifactBundle, key: Ed25519PrivateKey) -> SignedBundle:
    data = bundle.canonical_bytes()
    return SignedBundle(
        bundle=bundle,
        signature=base64.b64encode(key.sign(data)).decode(),
        public_key=_pub_b64(key.public_key()),
        digest=hashlib.sha256(data).hexdigest(),
    )


class ReplayGuard:
    """Tracks consumed nonces. Production must back this with durable storage."""

    def __init__(self) -> None:
        self._seen: set[str] = set()

    def consume(self, nonce: str) -> None:
        if nonce in self._seen:
            raise ReplayDetected(f"nonce {nonce} already used")
        self._seen.add(nonce)


def verify_bundle(
    signed: SignedBundle,
    *,
    trusted_public_key: str,
    expected_tenant: str,
    expected_agent_id: str,
    expected_assignment_id: str,
    replay_guard: ReplayGuard | None = None,
    now: datetime | None = None,
) -> ArtifactBundle:
    """Verify every property the agent must check before execution.

    Order matters: signature first, so no untrusted field is trusted before the
    bundle is known to be authentic.
    """
    if signed.public_key != trusted_public_key:
        raise BundleVerificationError("bundle signed by an untrusted key")

    raw = base64.b64decode(trusted_public_key)
    pub = Ed25519PublicKey.from_public_bytes(raw)
    data = signed.bundle.canonical_bytes()
    try:
        pub.verify(base64.b64decode(signed.signature), data)
    except InvalidSignature as exc:
        raise BundleVerificationError("signature verification failed") from exc

    if hashlib.sha256(data).hexdigest() != signed.digest:
        raise BundleVerificationError("combined digest mismatch")

    b = signed.bundle
    if b.tenant != expected_tenant:
        raise BundleVerificationError(f"tenant mismatch: {b.tenant} != {expected_tenant}")
    if b.target_agent_id != expected_agent_id:
        raise BundleVerificationError("bundle is not targeted at this agent")
    if b.assignment_id != expected_assignment_id:
        raise BundleVerificationError("assignment mismatch")
    if b.is_expired(now=now):
        raise BundleVerificationError(f"bundle expired at {b.expires_at}")
    if hashlib.sha256(b.powershell_script.encode()).hexdigest() != b.compiled_sha256:
        raise BundleVerificationError("compiled content digest mismatch")
    if hashlib.sha256(b.policy_yaml.encode()).hexdigest() != b.source_sha256:
        raise BundleVerificationError("source content digest mismatch")

    if replay_guard is not None:
        replay_guard.consume(b.nonce)
    return b
