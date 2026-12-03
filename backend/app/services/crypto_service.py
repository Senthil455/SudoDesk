from __future__ import annotations

import base64
import binascii
import hashlib
import html
import math
import re
from datetime import datetime, timezone
from urllib.parse import quote, unquote

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from app.core.errors import ValidationAppError
from app.execution.native.intel import identify_hash

COMMON_PASSWORDS = {
    "password",
    "password1",
    "password123",
    "123456",
    "12345678",
    "qwerty",
    "letmein",
    "admin",
    "welcome",
    "iloveyou",
    "monkey",
    "dragon",
    "football",
    "master",
    "sunshine",
    "princess",
    "abc123",
    "changeme",
}


def encode_operation(operation: str, text: str) -> str:
    if operation == "base64_encode":
        return base64.b64encode(text.encode("utf-8")).decode("ascii")
    if operation == "base64_decode":
        cleaned = re.sub(r"\s+", "", text)
        try:
            return base64.b64decode(cleaned, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError) as exc:
            raise ValidationAppError("Input is not valid UTF-8 Base64 data") from exc
    if operation == "url_encode":
        return quote(text, safe="")
    if operation == "url_decode":
        return unquote(text)
    if operation == "hex_encode":
        return text.encode("utf-8").hex()
    if operation == "hex_decode":
        cleaned = re.sub(r"(?i)0x|\s+", "", text)
        try:
            return bytes.fromhex(cleaned).decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValidationAppError("Input is not valid UTF-8 hexadecimal data") from exc
    if operation == "html_encode":
        return html.escape(text, quote=True)
    if operation == "html_decode":
        return html.unescape(text)
    raise ValidationAppError("Unsupported operation")


def hash_text(algorithm: str, text: str) -> str:
    if algorithm not in {"md5", "sha1", "sha256", "sha512"}:
        raise ValidationAppError("Unsupported hash algorithm")
    return hashlib.new(algorithm, text.encode("utf-8")).hexdigest()


def password_strength(password: str) -> dict:
    length = len(password)
    lower = any(c.islower() for c in password)
    upper = any(c.isupper() for c in password)
    digit = any(c.isdigit() for c in password)
    symbol = any(not c.isalnum() for c in password)
    pool = 0
    pool += 26 if lower else 0
    pool += 26 if upper else 0
    pool += 10 if digit else 0
    pool += 33 if symbol else 0
    pool += 10 if any(c.isspace() for c in password) else 0
    pool = max(pool, 1)
    entropy = round(length * math.log2(pool), 1)

    repeated = bool(re.search(r"(.)\1{2,}", password))
    sequential = bool(
        re.search(
            r"(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwer|asdf|zxcv)",
            password.lower(),
        )
    )
    common = password.lower() in COMMON_PASSWORDS
    varied = len(set(password)) / max(length, 1)
    unique = len(set(password))

    feedback: list[str] = []
    if length < 12:
        feedback.append("Use at least 12 characters; length is the strongest lever for passphrases.")
    if not lower or not upper:
        feedback.append("Mix uppercase and lowercase letters.")
    if not digit:
        feedback.append("Add at least one digit.")
    if not symbol:
        feedback.append("Add a symbol or use a multi-word passphrase with spaces.")
    if repeated:
        feedback.append("Avoid three or more repeated characters.")
    if sequential:
        feedback.append("Avoid keyboard sequences and consecutive runs.")
    if common:
        feedback.append("This passphrase appears in common-credential lists.")
    if length >= 16 and not repeated and not common:
        feedback.append("Good length. Prefer a unique passphrase you do not reuse anywhere.")

    effective_entropy = entropy
    if common:
        effective_entropy = min(effective_entropy, 12)
    if repeated or sequential:
        effective_entropy *= 0.75
    if varied < 0.5 and length > 8:
        effective_entropy *= 0.85
    effective_entropy = round(max(0.0, effective_entropy), 1)

    if effective_entropy >= 80 and length >= 14:
        score = 4
        label = "Strong"
    elif effective_entropy >= 60 and length >= 12:
        score = 3
        label = "Good"
    elif effective_entropy >= 38:
        score = 2
        label = "Fair"
    elif effective_entropy >= 24:
        score = 1
        label = "Weak"
    else:
        score = 0
        label = "Very weak"

    guesses = 2**effective_entropy if effective_entropy < 128 else float("inf")
    seconds = guesses / 2 / 1e10  # fast offline attacker, 10 billion guesses/sec
    if seconds < 1:
        crack = "Instantly"
    elif seconds < 3600:
        crack = f"{max(1, int(seconds // 60))} minute(s)"
    elif seconds < 86400:
        crack = f"{int(seconds // 3600)} hour(s)"
    elif seconds < 31536000:
        crack = f"{int(seconds // 86400)} day(s)"
    elif seconds < 3.156e9:
        crack = f"{int(seconds // 31536000)} year(s)"
    else:
        crack = "Centuries at 10B guesses/sec"

    checks = {
        "length_12": length >= 12,
        "lowercase": lower,
        "uppercase": upper,
        "number": digit,
        "symbol": symbol,
        "no_repeats": not repeated,
        "no_sequences": not sequential,
        "not_common": not common,
        "unique_chars": unique >= min(8, max(1, length // 2)),
    }
    return {
        "score": score,
        "label": label,
        "entropy_bits": effective_entropy,
        "length": length,
        "checks": checks,
        "feedback": feedback[:6],
        "crack_time_estimate": crack,
    }


def inspect_certificate(pem: str) -> dict:
    try:
        cert = x509.load_pem_x509_certificate(pem.encode("utf-8"))
    except ValueError as exc:
        raise ValidationAppError("The PEM certificate could not be parsed") from exc
    now = datetime.now(timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)

    def attr_dict(name) -> dict:
        result = {}
        for attr in name:
            result[attr.oid.dotted_string] = str(attr.value)
            display = attr.rfc4514_attribute_name
            if display:
                result[display] = str(attr.value)
        return result

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.DNSName
        )
    except x509.ExtensionNotFound:
        san = []
    try:
        basic = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = bool(basic.ca)
    except x509.ExtensionNotFound:
        is_ca = False

    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        key_type, key_size = "RSA", key.key_size
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_type, key_size = f"EC ({key.curve.name})", key.key_size
    elif isinstance(key, dsa.DSAPublicKey):
        key_type, key_size = "DSA", key.key_size
    elif isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        key_type, key_size = type(key).__name__, None
    else:
        key_type, key_size = type(key).__name__, None

    try:
        signature = cert.signature_algorithm_oid._name or cert.signature_algorithm_oid.dotted_string
    except AttributeError:
        signature = cert.signature_algorithm_oid.dotted_string
    from cryptography.hazmat.primitives import hashes

    return {
        "subject": attr_dict(cert.subject),
        "issuer": attr_dict(cert.issuer),
        "serial_number": str(cert.serial_number),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": (not_after - now).days,
        "is_expired": not_after <= now,
        "signature_algorithm": str(signature),
        "public_key_algorithm": key_type,
        "public_key_size": key_size,
        "san": san,
        "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "is_ca": is_ca,
        "version": cert.version.value,
    }


def identify(raw_hash: str) -> list[dict]:
    return identify_hash(raw_hash)
