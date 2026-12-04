from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from app.execution.context import ExecutionContext, ToolExecutionError, ToolResult, finding

WEAK_SIGNATURE_HASHES = {"md5", "sha1"}


def _key_details(key: Any) -> tuple[str, int | None]:
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC ({key.curve.name})", key.key_size
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456
    return type(key).__name__, None


def _signature_hash(certificate: x509.Certificate) -> str:
    try:
        algorithm = certificate.signature_hash_algorithm
    except (UnsupportedAlgorithm, ValueError):
        return "unknown"
    return algorithm.name if algorithm else "unknown"


def _load_certificates(pem: str) -> list[x509.Certificate]:
    try:
        return x509.load_pem_x509_certificates(pem.encode("utf-8"))
    except ValueError as exc:
        raise ToolExecutionError("The PEM bundle could not be parsed as one or more X.509 certificates") from exc


def _cert_validity(certificate: x509.Certificate) -> tuple[datetime, datetime]:
    not_before = getattr(certificate, "not_valid_before_utc", None) or certificate.not_valid_before.replace(
        tzinfo=timezone.utc
    )
    not_after = getattr(certificate, "not_valid_after_utc", None) or certificate.not_valid_after.replace(
        tzinfo=timezone.utc
    )
    return not_before, not_after


async def csr_inspect(ctx: ExecutionContext) -> ToolResult:
    pem = str(ctx.params["pem"]).strip()
    try:
        request = x509.load_pem_x509_csr(pem.encode("utf-8"))
    except ValueError as exc:
        raise ToolExecutionError("The PEM could not be parsed as a certificate signing request") from exc
    try:
        san = request.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.DNSName
        )
    except x509.ExtensionNotFound:
        san = []
    key_type, key_size = _key_details(request.public_key())
    hash_name = "unknown"
    try:
        algorithm = request.signature_hash_algorithm
        hash_name = algorithm.name if algorithm else "unknown"
    except (UnsupportedAlgorithm, ValueError):
        hash_name = "EdDSA"
    attributes = []
    for attribute in request.subject:
        attributes.append(
            {"name": attribute.rfc4514_attribute_name or attribute.oid.dotted_string, "value": str(attribute.value)[:300]}
        )
    common_name = next(
        (item["value"] for item in attributes if item["name"] == "CN"),
        "",
    )
    valid = bool(request.is_signature_valid)
    findings: list[dict] = []
    if not valid:
        findings.append(
            finding(
                "CSR signature is invalid",
                "critical",
                "The request's self-signature did not verify, so the CSR may be corrupt or forged.",
                "Reject the CSR and request a fresh key and signing request from the owner.",
            )
        )
    if key_type == "RSA" and key_size and key_size < 2048:
        findings.append(
            finding(
                "CSR uses a weak RSA key",
                "medium",
                f"The public key is RSA {key_size}-bit.",
                "Regenerate the key with at least 2048 bits (3072 preferred) or a modern elliptic curve.",
            )
        )
    if key_type == "DSA":
        findings.append(
            finding(
                "CSR uses DSA",
                "medium",
                "DSA is legacy and not widely supported by modern certificate authorities.",
                "Regenerate the CSR with RSA or ECDSA.",
            )
        )
    if hash_name in WEAK_SIGNATURE_HASHES:
        findings.append(
            finding(
                f"CSR is signed with {hash_name.upper()}",
                "medium",
                f"The request signature uses {hash_name}.",
                "Use SHA-256 or stronger for the CSR signature.",
            )
        )
    if not san:
        findings.append(
            finding(
                "CSR has no subject alternative names",
                "low",
                "No DNS SAN entries were found; modern clients ignore the common name for hostname validation.",
                "Include every DNS name the certificate must protect in the SAN extension.",
            )
        )
    lines = [
        "Certificate signing request inspection",
        f"Signature valid: {valid}",
        f"Signature algorithm: {hash_name}",
        f"Public key: {key_type} {key_size or ''}".rstrip(),
        f"Common name: {common_name or '(none)'}",
        "",
        f"Subject: {request.subject.rfc4514_string()}",
        f"Subject alternative names: {', '.join(san) or '(none)'}",
        "",
        "Subject attributes:",
    ]
    lines += [f"  {item['name']} = {item['value']}" for item in attributes] or ["  (none)"]
    lines += ["", "Only the public CSR is analysed; the private key is never requested or stored."]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "subject": request.subject.rfc4514_string(),
            "common_name": common_name,
            "san": san,
            "signature_valid": valid,
            "signature_hash": hash_name,
            "key_type": key_type,
            "key_size": key_size,
            "attributes": attributes,
            "sha256_fingerprint": hashlib.sha256(request.public_bytes(serialization.Encoding.DER)).hexdigest(),
        },
        findings=findings,
        metadata={"private_key_required": False},
    )


def _ssh_fingerprint(blob: bytes) -> str:
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def _parse_openssh_public(line: str) -> dict[str, Any] | None:
    tokens = line.strip().split()
    if len(tokens) < 2:
        return None
    key_type, encoded = tokens[0], tokens[1]
    if not key_type.startswith(("ssh-", "ecdsa-", "sk-")):
        return None
    try:
        blob = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        return None
    return {
        "key_type": key_type,
        "fingerprint": _ssh_fingerprint(blob),
        "comment": " ".join(tokens[2:])[:200],
        "bits": 256 if "ed25519" in key_type else (256 if "ecdsa" in key_type else None),
    }


async def ssh_key_inspect(ctx: ExecutionContext) -> ToolResult:
    path = ctx.file_path
    if not path or not path.exists():
        raise ToolExecutionError("The uploaded file is no longer available")
    if path.stat().st_size > 2 * 1024 * 1024:
        raise ToolExecutionError("The key file exceeds the 2 MB inspection limit")
    data = path.read_bytes()
    text = data.decode("utf-8", errors="replace")
    findings: list[dict] = []
    details: dict[str, Any] = {"encrypted": False, "private": False, "key_type": "unknown", "bits": None}

    if "PRIVATE KEY" in text:
        details["private"] = True
        try:
            if "BEGIN OPENSSH PRIVATE KEY" in text:
                key = serialization.load_ssh_private_key(data, password=None)
            else:
                key = serialization.load_pem_private_key(data, password=None)
        except TypeError:
            details["encrypted"] = True
            details["key_type"] = "encrypted private key"
            findings.append(
                finding(
                    "Encrypted private key submitted",
                    "info",
                    "The key is passphrase-protected, so only its container format could be confirmed.",
                    "Do not upload private keys to shared services; verify key handling with the owner.",
                )
            )
        except ValueError as exc:
            raise ToolExecutionError("The private key could not be parsed") from exc
        else:
            public_line = (
                key.public_key()
                .public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
                .decode("ascii", errors="replace")
            )
            parsed = _parse_openssh_public(public_line)
            details["key_type"], details["bits"] = _key_details(key.public_key())
            details["fingerprint"] = parsed["fingerprint"] if parsed else None
            findings.append(
                finding(
                    "Private key material uploaded",
                    "high",
                    "The sample contains a private key. Treat it as compromised once it leaves its intended host.",
                    "Rotate the key pair and distribute the new private key through a secret manager, never a ticket.",
                )
            )
    else:
        parsed = _parse_openssh_public(text.splitlines()[0] if text.splitlines() else "")
        if parsed is None and "PUBLIC KEY" in text:
            try:
                public_key = serialization.load_pem_public_key(data)
            except ValueError as exc:
                raise ToolExecutionError("The public key could not be parsed") from exc
            details["key_type"], details["bits"] = _key_details(public_key)
            der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            details["fingerprint"] = "SHA256:" + base64.b64encode(hashlib.sha256(der).digest()).decode("ascii").rstrip("=")
        elif parsed is None:
            raise ToolExecutionError("The file does not contain a recognized SSH or PEM public/private key")
        else:
            details.update(parsed)

    if details.get("key_type") == "RSA" and details.get("bits") and details["bits"] < 2048:
        findings.append(
            finding(
                "Weak SSH RSA key",
                "medium",
                f"The RSA key is {details['bits']}-bit.",
                "Replace it with an RSA key of at least 3072 bits or an Ed25519 key.",
            )
        )
    if details.get("key_type") == "DSA":
        findings.append(
            finding(
                "DSA SSH key",
                "high",
                "DSA is deprecated and disabled by modern OpenSSH releases.",
                "Replace the key with Ed25519 or ECDSA.",
            )
        )
    lines = [
        "SSH key inspection",
        f"Key container: {'private' if details['private'] else 'public'}",
        f"Key type: {details['key_type']}",
        f"Bits: {details['bits'] or 'unknown'}",
        f"Encrypted: {details['encrypted']}",
        f"Fingerprint: {details.get('fingerprint') or 'unavailable'}",
        f"Comment: {details.get('comment') or '(none)'}",
        "",
        "Private key material is never printed. Revoke or rotate any key that has been shared.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(summary=details, findings=findings)


async def certificate_chain_validate(ctx: ExecutionContext) -> ToolResult:
    pem = str(ctx.params["pem"]).strip()
    certificates = _load_certificates(pem)
    if not certificates:
        raise ToolExecutionError("No certificates were found in the PEM bundle")
    if len(certificates) > 20:
        raise ToolExecutionError("At most 20 certificates may be validated in one request")
    now = datetime.now(timezone.utc)
    entries: list[dict[str, Any]] = []
    findings: list[dict] = []
    for index, certificate in enumerate(certificates):
        not_before, not_after = _cert_validity(certificate)
        key_type, key_size = _key_details(certificate.public_key())
        hash_name = _signature_hash(certificate)
        try:
            basic = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
            is_ca = bool(basic.ca)
        except x509.ExtensionNotFound:
            is_ca = False
        expired = not_after < now
        not_yet_valid = not_before > now
        entries.append(
            {
                "index": index,
                "subject": certificate.subject.rfc4514_string(),
                "issuer": certificate.issuer.rfc4514_string(),
                "not_before": not_before.isoformat(),
                "not_after": not_after.isoformat(),
                "expired": expired,
                "not_yet_valid": not_yet_valid,
                "key_type": key_type,
                "key_size": key_size,
                "signature_hash": hash_name,
                "is_ca": is_ca,
                "self_signed": certificate.subject == certificate.issuer,
            }
        )
        if expired:
            findings.append(
                finding(
                    f"Certificate {index} is expired",
                    "high",
                    f"{certificate.subject.rfc4514_string()} expired on {not_after.date().isoformat()}.",
                    "Replace the expired certificate and verify automated renewal.",
                )
            )
        if not_yet_valid:
            findings.append(
                finding(
                    f"Certificate {index} is not yet valid",
                    "medium",
                    f"The certificate becomes valid on {not_before.isoformat()}.",
                    "Check the issuing system clock and deployment timing.",
                )
            )
        if hash_name in WEAK_SIGNATURE_HASHES:
            findings.append(
                finding(
                    f"Certificate {index} uses a weak signature hash",
                    "medium",
                    f"The certificate signature uses {hash_name.upper()}.",
                    "Reissue the certificate with SHA-256 or stronger.",
                )
            )
        if key_type == "RSA" and key_size and key_size < 2048:
            findings.append(
                finding(
                    f"Certificate {index} uses a weak RSA key",
                    "medium",
                    f"The public key is RSA {key_size}-bit.",
                    "Reissue the certificate with a key of at least 2048 bits (3072 preferred).",
                )
            )

    links: list[dict[str, Any]] = []
    for index in range(len(certificates) - 1):
        child = certificates[index]
        parent = certificates[index + 1]
        name_match = child.issuer == parent.subject
        signature_valid = False
        if name_match:
            try:
                child.verify_directly_issued_by(parent)
                signature_valid = True
            except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
                signature_valid = False
        links.append(
            {
                "child": index,
                "parent": index + 1,
                "issuer_matches": name_match,
                "signature_valid": signature_valid,
            }
        )
        if not name_match:
            findings.append(
                finding(
                    "Certificate chain order is broken",
                    "high",
                    f"Certificate {index} was not issued by certificate {index + 1}.",
                    "Order the bundle leaf-first and ensure every intermediate certificate is included.",
                )
            )
        elif not signature_valid:
            findings.append(
                finding(
                    "Certificate chain signature does not verify",
                    "high",
                    f"Certificate {index} carries a signature that certificate {index + 1} does not validate.",
                    "Replace the mismatched certificate and rebuild the chain from the CA bundle.",
                )
            )

    last = certificates[-1]
    if not (last.subject == last.issuer):
        findings.append(
            finding(
                "Trust anchor is not self-signed",
                "medium",
                "The final certificate in the bundle is not self-signed, so the chain may be incomplete.",
                "Append the issuing root certificate or rely on the platform trust store instead of sending a partial chain.",
            )
        )
    lines = [f"Certificate chain validation ({len(certificates)} certificate(s))", ""]
    for entry in entries:
        lines += [
            f"[{entry['index']}] {entry['subject']}",
            f"    Issuer: {entry['issuer']}",
            f"    Validity: {entry['not_before']} -> {entry['not_after']}"
            + (" (EXPIRED)" if entry["expired"] else ""),
            f"    Key: {entry['key_type']} {entry['key_size'] or ''} | Signature: {entry['signature_hash']} | CA: {entry['is_ca']}",
        ]
    lines += ["", "Chain links:"]
    lines += [
        f"  {link['child']} -> {link['parent']}: issuer match {link['issuer_matches']}, signature valid {link['signature_valid']}"
        for link in links
    ] or ["  (single certificate)"]
    lines += [
        "",
        "Chain validation uses the supplied bundle only; it does not consult the system trust store "
        "and does not check revocation.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "certificate_count": len(certificates),
            "certificates": entries,
            "links": links,
            "valid": all(
                not entry["expired"]
                and not entry["not_yet_valid"]
                and entry["signature_hash"] not in WEAK_SIGNATURE_HASHES
                for entry in entries
            )
            and all(link["issuer_matches"] and link["signature_valid"] for link in links),
        },
        findings=findings,
        metadata={"trust_store": "not consulted", "revocation": "not checked"},
    )
