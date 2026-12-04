"""Built-in tool engines that need no operating-system packages.

These replace the external binaries used earlier (openssl, exiftool, binwalk,
john, hashcat, cyberchef). Everything here is pure Python plus the
``cryptography`` library that the backend already depends on, so the tools
behave identically on any host and inside the API process or a worker.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import re
import struct
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

from app.execution.context import ExecutionContext, ToolExecutionError, ToolResult, finding
from app.execution.native.commands import JOHN_FORMATS, HASHCAT_MODES, WORDLIST_PATH

# ============================================================== OpenSSL engine

OPENSSL_OPERATIONS = {"certificate", "csr", "public-key", "crl"}


def _key_details(key: Any) -> tuple[str, int | None]:
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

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


def _signature_name(value: Any) -> str:
    return getattr(value, "name", None) or str(value) or "unknown"


def _load_object(data: bytes, operation: str) -> Any:
    from cryptography import x509

    loaders = {
        "certificate": (x509.load_pem_x509_certificate, x509.load_der_x509_certificate),
        "csr": (x509.load_pem_x509_csr, x509.load_der_x509_csr),
        "crl": (x509.load_pem_x509_crl, x509.load_der_x509_crl),
    }
    if operation == "public-key":
        from cryptography.hazmat.primitives import serialization

        for loader in (serialization.load_pem_public_key, serialization.load_der_public_key):
            try:
                return loader(data)
            except (ValueError, TypeError, binascii.Error):
                continue
        raise ToolExecutionError("The uploaded file is not a public key in PEM or DER form")
    if operation not in loaders:
        raise ToolExecutionError("Unsupported OpenSSL operation")
    pem_loader, der_loader = loaders[operation]
    for loader in (pem_loader, der_loader):
        try:
            return loader(data)
        except (ValueError, TypeError, binascii.Error):
            continue
    raise ToolExecutionError(
        f"The uploaded file is not a valid {operation.replace('-', ' ')} in PEM or DER form"
    )


def _utc(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return None


async def openssl_inspect(ctx: ExecutionContext) -> ToolResult:
    """Parse certificates, CSRs, CRLs and public keys with the cryptography library."""
    path = ctx.file_path
    if not path or not path.exists():
        raise ToolExecutionError("The uploaded file is no longer available")
    operation = str(ctx.params.get("operation", "certificate"))
    if operation not in OPENSSL_OPERATIONS:
        raise ToolExecutionError("Unsupported OpenSSL operation")
    data = path.read_bytes()
    if not data:
        raise ToolExecutionError("The uploaded file is empty")
    if len(data) > 10 * 1024 * 1024:
        raise ToolExecutionError("The uploaded object exceeds the 10 MB inspection limit")

    await ctx.log("info", f"Parsing the uploaded {operation} in-process (no external OpenSSL binary)")
    obj = _load_object(data, operation)
    fields: dict[str, Any] = {"operation": operation, "format": "PEM" if data.lstrip().startswith(b"-----BEGIN") else "DER"}
    findings: list[dict] = []

    if operation == "public-key":
        key_type, bits = _key_details(obj)
        fields.update({"key_type": key_type, "key_bits": bits})
    else:
        fields["subject"] = obj.subject.rfc4514_string()[:1000]
        fields["issuer"] = obj.issuer.rfc4514_string()[:1000]
        if operation == "crl":
            this_update = _utc(getattr(obj, "last_update_utc", None))
            next_update = _utc(getattr(obj, "next_update_utc", None))
            fields["last_update"] = this_update.isoformat() if this_update else None
            fields["next_update"] = next_update.isoformat() if next_update else None
            revoked = []
            for entry in list(obj)[:500]:
                revoked.append(
                    {
                        "serial": str(entry.serial_number)[:80],
                        "revoked_at": _utc(getattr(entry, "revocation_date_utc", None)).isoformat()
                        if _utc(getattr(entry, "revocation_date_utc", None))
                        else None,
                        "reason": getattr(getattr(entry, "reason", None), "name", None),
                    }
                )
            fields["revoked_count"] = len(list(obj))
            fields["revoked"] = revoked
            fields["signature_algorithm"] = _signature_name(obj.signature_hash_algorithm)
            if next_update and next_update < datetime.now(timezone.utc):
                findings.append(
                    finding(
                        "Certificate revocation list is stale",
                        "medium",
                        f"The CRL nextUpdate value is {next_update.isoformat()}, which is in the past.",
                        "Publish a fresh CRL so revocation information remains trustworthy.",
                    )
                )
        else:
            not_before = _utc(getattr(obj, "not_valid_before_utc", None))
            not_after = _utc(getattr(obj, "not_valid_after_utc", None))
            fields["not_before"] = not_before.isoformat() if not_before else None
            fields["not_after"] = not_after.isoformat() if not_after else None
            fields["signature_algorithm"] = _signature_name(obj.signature_hash_algorithm)
            key: Any = None
            try:
                key = obj.public_key()
            except Exception:  # pragma: no cover - malformed key material
                key = None
            if key is not None:
                key_type, bits = _key_details(key)
                fields["key_type"] = key_type
                fields["key_bits"] = bits
            if operation == "certificate":
                names = set()
                try:
                    from cryptography import x509 as _x509

                    san = obj.extensions.get_extension_for_class(_x509.SubjectAlternativeName).value
                    names = set(san.get_values_for_type(_x509.DNSName))
                    names |= {str(ip) for ip in san.get_values_for_type(_x509.IPAddress)}
                except Exception:
                    names = set()
                fields["dns_names"] = sorted(str(name)[:253] for name in names)[:100]
                fields["serial_number"] = str(obj.serial_number)[:80]
                fields["is_ca"] = False
                try:
                    from cryptography import x509 as _x509

                    fields["is_ca"] = bool(
                        obj.extensions.get_extension_for_class(_x509.BasicConstraints).value.ca
                    )
                except Exception:
                    pass
            else:
                self_signed = False
                try:
                    self_signed = obj.is_signature_valid
                except Exception:
                    self_signed = None
                fields["signature_verified"] = self_signed
                if self_signed is False:
                    findings.append(
                        finding(
                            "CSR signature verification failed",
                            "high",
                            "The certificate signing request self-signature did not verify against its own public key.",
                            "Reject the request and obtain a fresh key and CSR from the owner.",
                        )
                    )

            if operation == "certificate":
                now = datetime.now(timezone.utc)
                if not_after and not_after < now:
                    findings.append(
                        finding(
                            "Certificate has expired",
                            "high",
                            f"The certificate expired on {not_after.date().isoformat()}.",
                            "Replace the certificate and verify automated renewal.",
                        )
                    )
                elif not_after and (not_after - now).days <= 30:
                    findings.append(
                        finding(
                            "Certificate expires soon",
                            "medium",
                            f"The certificate expires in {(not_after - now).days} day(s).",
                            "Renew the certificate and verify automated rotation.",
                        )
                    )

    bits = fields.get("key_bits")
    if isinstance(bits, int) and fields.get("key_type", "").startswith(("RSA", "DSA")) and bits < 2048:
        findings.append(
            finding(
                "Weak public key",
                "medium",
                f"The inspected key is {bits}-bit, below current recommendations.",
                "Reissue with RSA 2048+ or a modern elliptic curve.",
            )
        )
    algorithm = str(fields.get("signature_algorithm", "")).lower()
    if "sha1" in algorithm or "md5" in algorithm:
        findings.append(
            finding(
                "Weak signature hash",
                "medium",
                f"The signature algorithm {fields.get('signature_algorithm')} uses a legacy hash.",
                "Reissue the object with SHA-256 or stronger.",
            )
        )

    lines = [
        f"OpenSSL-compatible {operation} inspection (built-in parser)",
        f"Subject: {fields.get('subject') or '(not applicable)'}",
        f"Format: {fields['format']}",
    ]
    if operation == "crl":
        lines.append(f"Revoked entries: {fields.get('revoked_count')}")
    elif operation != "public-key":
        lines += [
            f"Issuer: {fields.get('issuer') or '(not present)'}",
            f"Validity: {fields.get('not_before') or 'n/a'} -> {fields.get('not_after') or 'n/a'}",
            f"Public key: {fields.get('key_type') or 'n/a'} {fields.get('key_bits') or ''}".rstrip(),
            f"Signature algorithm: {fields.get('signature_algorithm') or 'n/a'}",
            f"DNS names: {', '.join(fields.get('dns_names') or []) or '(none)'}",
            f"Signature verified: {fields.get('signature_verified', 'n/a')}",
        ]
    else:
        lines.append(f"Public key: {fields.get('key_type')} {fields.get('key_bits') or ''}".rstrip())
    lines += [
        "",
        "Only public certificates, CSRs, CRLs and public keys are accepted. Encryption,",
        "signing, key generation and private-key operations are not exposed.",
    ]
    ctx.output.add("\n".join(str(line) for line in lines) + "\n")
    return ToolResult(summary=fields, findings=findings, metadata={"engine": "cryptography"})


# ============================================================ password audits


def _md4(message: bytes) -> bytes:
    """Pure-Python MD4, required for NTLM (NT) hash verification."""
    mask = 0xFFFFFFFF
    msg = bytearray(message)
    bit_len = (8 * len(msg)) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", bit_len)

    def left_rotate(value: int, shift: int) -> int:
        value &= mask
        return ((value << shift) | (value >> (32 - shift))) & mask

    a0, b0, c0, d0 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for offset in range(0, len(msg), 64):
        x = struct.unpack("<16I", bytes(msg[offset : offset + 64]))
        a, b, c, d = a0, b0, c0, d0

        def f(xv: int, yv: int, zv: int) -> int:
            return (xv & yv) | (~xv & zv)

        def g(xv: int, yv: int, zv: int) -> int:
            return (xv & yv) | (xv & zv) | (yv & zv)

        def h(xv: int, yv: int, zv: int) -> int:
            return xv ^ yv ^ zv

        for index in range(16):
            shift = (3, 7, 11, 19)[index % 4]
            if index % 4 == 0:
                a = left_rotate(a + f(b, c, d) + x[index], shift)
            elif index % 4 == 1:
                d = left_rotate(d + f(a, b, c) + x[index], shift)
            elif index % 4 == 2:
                c = left_rotate(c + f(d, a, b) + x[index], shift)
            else:
                b = left_rotate(b + f(c, d, a) + x[index], shift)
        for index in range(16):
            k = (index % 4) * 4 + index // 4
            shift = (3, 5, 9, 13)[index % 4]
            value = (x[k] + 0x5A827999) & mask
            if index % 4 == 0:
                a = left_rotate(a + g(b, c, d) + value, shift)
            elif index % 4 == 1:
                d = left_rotate(d + g(a, b, c) + value, shift)
            elif index % 4 == 2:
                c = left_rotate(c + g(d, a, b) + value, shift)
            else:
                b = left_rotate(b + g(c, d, a) + value, shift)
        order = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
        for index in range(16):
            k = order[index]
            shift = (3, 9, 11, 15)[index % 4]
            value = (x[k] + 0x6ED9EBA1) & mask
            if index % 4 == 0:
                a = left_rotate(a + h(b, c, d) + value, shift)
            elif index % 4 == 1:
                d = left_rotate(d + h(a, b, c) + value, shift)
            elif index % 4 == 2:
                c = left_rotate(c + h(d, a, b) + value, shift)
            else:
                b = left_rotate(b + h(c, d, a) + value, shift)
        a0 = (a0 + a) & mask
        b0 = (b0 + b) & mask
        c0 = (c0 + c) & mask
        d0 = (d0 + d) & mask
    return struct.pack("<4I", a0, b0, c0, d0)


def _digest(word: str, algorithm: str) -> str:
    raw = word.encode("utf-8", errors="replace")
    if algorithm == "ntlm":
        return _md4(word.encode("utf-16-le", errors="replace")).hex()
    return hashlib.new(algorithm, raw).hexdigest()


HASH_ALGORITHMS = {
    "md5": "md5",
    "sha1": "sha1",
    "sha256": "sha256",
    "sha512": "sha512",
    "ntlm": "ntlm",
}

LENGTH_TO_ALGORITHM = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}


def _read_hashes(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ToolExecutionError("The uploaded hash file could not be read") from exc
    hashes: list[str] = []
    for line in text.splitlines()[:5000]:
        candidate = line.strip().split(":", 1)[-1] if line.count(":") == 1 else line.strip()
        candidate = candidate.strip().strip('"')
        if not candidate or candidate.startswith("#"):
            continue
        if re.fullmatch(r"[0-9A-Fa-f]{16,128}", candidate) and candidate not in hashes:
            hashes.append(candidate.lower())
        if len(hashes) >= 500:
            break
    if not hashes:
        raise ToolExecutionError("No supported hash values were found in the uploaded file")
    return hashes


def _wordlist() -> list[str]:
    try:
        return [line.strip() for line in WORDLIST_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    except OSError:
        return []


def _mask(value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        return "***"
    return cleaned[:1] + "*" * min(12, max(3, len(cleaned) - 1))


def crack_dictionary(hashes: list[str], algorithm: str, words: list[str]) -> list[dict[str, str]]:
    """Run a real dictionary attack over the bundled wordlist."""
    wanted = set(hashes)
    recovered: list[dict[str, str]] = []
    for word in words:
        if not wanted:
            break
        digest = _digest(word, algorithm)
        if digest in wanted:
            wanted.discard(digest)
            recovered.append(
                {"hash": digest[:12] + ("…" if len(digest) > 12 else ""), "plaintext_preview": _mask(word)}
            )
    return recovered


def _resolve_algorithm(params: dict[str, Any], hashes: list[str], *, john: bool) -> str:
    selected = str(params.get("format" if john else "mode", "auto"))
    if selected == "auto":
        lengths = {len(value) for value in hashes}
        for length in sorted(lengths):
            if length in LENGTH_TO_ALGORITHM:
                return LENGTH_TO_ALGORITHM[length]
        raise ToolExecutionError(
            "The hash length could not be recognised automatically; select a format explicitly"
        )
    if john:
        mapped = JOHN_FORMATS.get(selected)
    else:
        mapped = HASHCAT_MODES.get(selected)
    if not mapped:
        raise ToolExecutionError("Unsupported hash format")
    return mapped


async def _password_audit(ctx: ExecutionContext, *, john: bool) -> ToolResult:
    path = ctx.file_path
    if not path or not path.exists():
        raise ToolExecutionError("The uploaded file is no longer available")
    hashes = _read_hashes(path)
    algorithm = _resolve_algorithm(ctx.params, hashes, john=john)
    engine_name = "John the Ripper-compatible" if john else "Hashcat-compatible"
    words = _wordlist()
    if not words:
        raise ToolExecutionError("The bundled wordlist could not be loaded")
    await ctx.log(
        "info",
        f"{engine_name} dictionary audit with {len(hashes)} hash(es), {algorithm}, bundled {len(words)}-entry list",
    )
    recovered = crack_dictionary(hashes, algorithm, words)
    findings: list[dict] = []
    if recovered:
        findings.append(
            finding(
                "Weak passwords recovered from the hash file",
                "high",
                f"{len(recovered)} credential(s) matched the bundled common wordlist ({algorithm}).",
                "Force a reset for the affected accounts, require unique strong credentials and enable MFA.",
            )
        )
    lines = [
        f"{engine_name} dictionary audit ({algorithm})",
        f"Hashes loaded: {len(hashes)}",
        f"Wordlist entries: {len(words)}",
        f"Recovered credentials: {len(recovered)}",
        "",
        "Recovered values are masked in this report; plaintext is never printed or stored.",
    ]
    lines += [f"  {item['hash']}: {item['plaintext_preview']}" for item in recovered[:100]]
    lines += [
        "",
        "Only the uploaded hash file and the bundled minimal wordlist are used. Incremental,",
        "rule-based and mask attacks are not exposed. Run only against authorized datasets.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "format": algorithm,
            "hash_count": len(hashes),
            "recovered_count": len(recovered),
            "recovered": recovered,
            "wordlist": "bundled common list",
            "wordlist_entries": len(words),
        },
        findings=findings,
        metadata={"values_masked": True, "engine": "built-in dictionary engine"},
    )


async def john_audit(ctx: ExecutionContext) -> ToolResult:
    return await _password_audit(ctx, john=True)


async def hashcat_audit(ctx: ExecutionContext) -> ToolResult:
    return await _password_audit(ctx, john=False)


# ================================================================= ExifTool


EXIF_TAGS = {
    0x0100: "ImageWidth",
    0x0101: "ImageHeight",
    0x010E: "ImageDescription",
    0x010F: "Make",
    0x0110: "Model",
    0x0112: "Orientation",
    0x011A: "XResolution",
    0x011B: "YResolution",
    0x0128: "ResolutionUnit",
    0x0131: "Software",
    0x0132: "ModifyDate",
    0x013B: "Artist",
    0x013C: "HostComputer",
    0x8298: "Copyright",
    0x829A: "ExposureTime",
    0x829D: "FNumber",
    0x8769: "ExifOffset",
    0x8822: "ExposureProgram",
    0x8825: "GPSInfo",
    0x8827: "ISO",
    0x9003: "DateTimeOriginal",
    0x9004: "DateTimeDigitized",
    0x920A: "FocalLength",
    0x9286: "UserComment",
    0xA002: "PixelXDimension",
    0xA003: "PixelYDimension",
    0xA405: "FocalLengthIn35mmFormat",
    0xA434: "LensModel",
    0xA430: "OwnerName",
}

GPS_TAGS = {
    0x0000: "GPSVersionID",
    0x0001: "GPSLatitudeRef",
    0x0002: "GPSLatitude",
    0x0003: "GPSLongitudeRef",
    0x0004: "GPSLongitude",
    0x0005: "GPSAltitudeRef",
    0x0006: "GPSAltitude",
    0x0007: "GPSTimeStamp",
}

TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}
TYPE_FORMATS = {1: "B", 3: "H", 4: "I", 6: "b", 8: "h", 9: "i", 11: "f", 12: "d"}


def _read_tiff(data: bytes) -> dict[str, str]:
    """Best-effort TIFF/EXIF IFD walker used for JPEG, TIFF and PNG EXIF blocks."""
    if len(data) < 8 or data[:2] not in (b"II", b"MM"):
        return {}
    endian = "<" if data[:2] == b"II" else ">"
    if struct.unpack(endian + "H", data[2:4])[0] != 42:
        return {}
    output: dict[str, str] = {}

    def read_ifd(offset: int, tags: dict[int, str], depth: int = 0) -> None:
        if depth > 2 or offset <= 0 or offset + 2 > len(data):
            return
        count = struct.unpack_from(endian + "H", data, offset)[0]
        count = min(count, 200)
        for index in range(count):
            entry = offset + 2 + index * 12
            if entry + 12 > len(data):
                return
            tag, field_type, value_count = struct.unpack_from(endian + "HHI", data, entry)
            if field_type not in TYPE_SIZES:
                continue
            total = TYPE_SIZES[field_type] * value_count
            raw_offset = entry + 8
            if total > 4:
                pointer = struct.unpack_from(endian + "I", data, raw_offset)[0]
                if pointer + total > len(data):
                    continue
                raw = data[pointer : pointer + total]
            else:
                raw = data[raw_offset : raw_offset + total]
            name = tags.get(tag)
            if name in {"ExifOffset", "GPSInfo"}:
                pointer = struct.unpack_from(endian + "I", data, raw_offset)[0]
                nested = EXIF_TAGS if name == "ExifOffset" else GPS_TAGS
                read_ifd(pointer, nested, depth + 1)
                continue
            if not name:
                continue
            if field_type == 2:
                text = raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
            elif field_type in (5, 10) and len(raw) >= 8:
                numerator, denominator = struct.unpack(endian + ("II" if field_type == 5 else "ii"), raw[:8])
                text = f"{numerator}/{denominator}" if denominator else str(numerator)
            elif field_type in TYPE_FORMATS:
                fmt = TYPE_FORMATS[field_type]
                size = struct.calcsize(fmt)
                values = [
                    struct.unpack_from(endian + fmt, raw, position)[0]
                    for position in range(0, len(raw) - size + 1, size)
                ][:8]
                if field_type in (11, 12):
                    text = ", ".join(f"{value:.4f}" for value in values)
                else:
                    text = ", ".join(str(value) for value in values)
            else:
                text = raw[:120].decode("utf-8", errors="replace").strip()
            text = text.strip()
            if text and len(str(output)) < 4000:
                output[name] = text[:300]

    read_ifd(struct.unpack(endian + "I", data[4:8])[0], EXIF_TAGS)
    return output


def _jpeg_metadata(data: bytes) -> dict[str, str]:
    output: dict[str, str] = {}
    position = 2
    while position + 4 <= len(data) and position < 2_000_000:
        if data[position] != 0xFF:
            position += 1
            continue
        marker = data[position + 1]
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            position += 2
            continue
        if position + 4 > len(data):
            break
        length = struct.unpack(">H", data[position + 2 : position + 4])[0]
        segment = data[position + 4 : position + 2 + length]
        if marker == 0xE1 and segment.startswith(b"Exif\x00\x00"):
            output.update(_read_tiff(segment[6:]))
        elif marker == 0xE1 and b"<x:xmpmeta" in segment[:4096]:
            output.update(_xmp_metadata(segment))
        elif marker == 0xE0 and segment.startswith(b"JFIF"):
            output["JFIFVersion"] = f"{segment[7]}.{segment[8]:02d}" if len(segment) > 8 else "present"
        elif marker == 0xED and segment.startswith(b"Photoshop"):
            output["PhotoshopIRB"] = "present"
        elif marker == 0xFE:
            text = segment.decode("utf-8", errors="replace").strip()
            if text:
                output["Comment"] = text[:300]
        if marker == 0xDA:
            break
        position += 2 + length
    if len(data) > 6 and data[-2:] == b"\xff\xd9":
        output.setdefault("FileType", "JPEG")
    return output


def _xmp_metadata(raw: bytes) -> dict[str, str]:
    text = raw.decode("utf-8", errors="replace")
    output: dict[str, str] = {}
    for key in ("CreatorTool", "CreateDate", "ModifyDate", "Creator", "Rights", "Title"):
        match = re.search(rf"{key}=[\"']([^\"']{{1,200}})[\"']", text)
        if match:
            output[f"XMP:{key}"] = match.group(1)
    return output


def _png_metadata(data: bytes) -> dict[str, str]:
    output: dict[str, str] = {}
    position = 8
    while position + 8 <= len(data) and position < 4_000_000:
        length = struct.unpack(">I", data[position : position + 4])[0]
        if length > 8_000_000:
            break
        kind = data[position + 4 : position + 8]
        payload = data[position + 8 : position + 8 + length]
        if kind == b"IHDR" and len(payload) >= 13:
            width, height, depth, color = struct.unpack(">IIBB", payload[:10])
            output.update(
                {"ImageWidth": str(width), "ImageHeight": str(height), "BitDepth": str(depth), "ColorType": str(color)}
            )
        elif kind == b"tEXt" and b"\x00" in payload:
            key, value = payload.split(b"\x00", 1)
            output[key.decode("latin-1", errors="replace")[:60]] = value.decode("utf-8", errors="replace")[:300]
        elif kind == b"iTXt" and b"\x00" in payload:
            key = payload.split(b"\x00", 1)[0]
            output[key.decode("latin-1", errors="replace")[:60]] = payload[-300:].decode("utf-8", errors="replace")
        elif kind == b"zTXt" and b"\x00" in payload:
            key, rest = payload.split(b"\x00", 1)
            if len(rest) > 1:
                try:
                    output[key.decode("latin-1", errors="replace")[:60]] = zlib.decompress(rest[1:])[:300].decode(
                        "utf-8", errors="replace"
                    )
                except zlib.error:
                    pass
        elif kind == b"eXIf":
            output.update(_read_tiff(payload))
        if kind == b"IEND":
            break
        position += 12 + length
    return output


def _pdf_metadata(data: bytes) -> dict[str, str]:
    output: dict[str, str] = {}
    text = data[:4_000_000].decode("latin-1", errors="replace")
    mapping = {
        "Title": "Title",
        "Author": "Author",
        "Subject": "Subject",
        "Keywords": "Keywords",
        "Creator": "Creator",
        "Producer": "Producer",
        "CreationDate": "CreateDate",
        "ModDate": "ModifyDate",
    }
    for key, name in mapping.items():
        match = re.search(
            rf"/{key}\s*(?:\((?:[^()\\]|\\.){{0,300}}\)|<[0-9A-Fa-f\s]{{2,600}}>)", text
        )
        if not match:
            continue
        raw = match.group(0)
        if "(" in raw:
            value = re.sub(r"\\(.)", r"\1", raw.split("(", 1)[1].rsplit(")", 1)[0])
        else:
            hex_value = re.sub(r"[^0-9A-Fa-f]", "", raw.split("<", 1)[1].rsplit(">", 1)[0])
            try:
                value = bytes.fromhex(hex_value).decode("utf-16-be", errors="replace")
            except ValueError:
                continue
        value = value.strip().replace("\x00", "")
        if value:
            output[name] = value[:300]
    return output


def _ooxml_metadata(data: bytes) -> dict[str, str]:
    output: dict[str, str] = {}
    try:
        import zipfile

        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for member in ("docProps/core.xml", "docProps/app.xml"):
                if member not in archive.namelist():
                    continue
                text = archive.read(member)[:200_000].decode("utf-8", errors="replace")
                for key in (
                    "dc:creator",
                    "cp:lastModifiedBy",
                    "dc:title",
                    "dc:subject",
                    "cp:keywords",
                    "dcterms:created",
                    "dcterms:modified",
                    "Application",
                    "Company",
                ):
                    match = re.search(rf"<{key}[^>]*>([^<]{{0,300}})</{key}>", text)
                    if match and match.group(1).strip():
                        output[key.split(":")[-1]] = match.group(1).strip()[:300]
    except (zipfile.BadZipFile, OSError):
        return {}
    return output


def extract_metadata(data: bytes, name: str = "") -> dict[str, str]:
    """Extract embedded metadata using built-in parsers instead of ExifTool."""
    lowered = name.lower()
    metadata: dict[str, str] = {}
    if data[:2] == b"\xff\xd8":
        metadata.update(_jpeg_metadata(data))
    elif data[:8] == b"\x89PNG\r\n\x1a\n":
        metadata.update(_png_metadata(data))
    elif data[:6] in (b"GIF87a", b"GIF89a") and len(data) >= 10:
        width, height = struct.unpack("<HH", data[6:10])
        metadata.update({"ImageWidth": str(width), "ImageHeight": str(height), "FileType": "GIF"})
    elif data[:4] in (b"II*\x00", b"MM\x00*"):
        metadata.update(_read_tiff(data))
    elif data[:4] == b"%PDF":
        metadata.update(_pdf_metadata(data))
    elif data[:2] == b"PK" and (lowered.endswith((".docx", ".xlsx", ".pptx", ".docm", ".xlsm"))):
        metadata.update(_ooxml_metadata(data))
    elif lowered.endswith((".docx", ".xlsx", ".pptx")):
        metadata.update(_ooxml_metadata(data))
    elif data[:3] == b"ID3":
        metadata.update(_id3_metadata(data))
    return metadata


def _id3_metadata(data: bytes) -> dict[str, str]:
    frame_names = {"TIT2": "Title", "TPE1": "Artist", "TALB": "Album", "TCON": "Genre", "TDRC": "Year", "TSSE": "Encoder"}
    output: dict[str, str] = {}
    size = 0
    for byte in data[6:10]:
        size = (size << 7) | (byte & 0x7F)
    position = 10
    end = min(len(data), 10 + size)
    while position + 10 <= end and len(output) < 20:
        frame_id = data[position : position + 4].decode("latin-1", errors="ignore")
        if not frame_id.strip("\x00"):
            break
        frame_size = int.from_bytes(data[position + 4 : position + 8], "big")
        payload = data[position + 10 : position + 10 + frame_size]
        name = frame_names.get(frame_id)
        if name and payload:
            encoding = payload[0]
            body = payload[1:]
            text = body.decode("utf-16", errors="replace") if encoding in (1, 2) else body.decode("latin-1", errors="replace")
            output[name] = text.replace("\x00", "").strip()[:300]
        position += 10 + frame_size
    return output


async def exiftool_scan(ctx: ExecutionContext) -> ToolResult:
    path = ctx.file_path
    if not path or not path.exists():
        raise ToolExecutionError("The uploaded file is no longer available")
    size = path.stat().st_size
    if size == 0:
        raise ToolExecutionError("The uploaded file is empty")
    data = path.read_bytes()[:32 * 1024 * 1024]
    await ctx.log("info", "Extracting embedded metadata with the built-in parsers")
    metadata = extract_metadata(data, path.name or str(ctx.params.get("_original_name", "")))
    findings: list[dict] = []
    gps_keys = [key for key in metadata if key.lower().startswith("gps") or "location" in key.lower()]
    if gps_keys:
        findings.append(
            finding(
                "Embedded geolocation metadata",
                "low",
                "The file contains GPS or location fields that may expose where it was created: "
                + ", ".join(gps_keys[:6]),
                "Strip metadata before publishing files if location privacy matters.",
            )
        )
    author_keys = [
        key
        for key in metadata
        if any(marker in key.lower() for marker in ("author", "creator", "owner", "artist", "lastmodifiedby"))
    ]
    if author_keys:
        findings.append(
            finding(
                "Author or owner metadata present",
                "info",
                "Document metadata identifies an author or owner: " + ", ".join(author_keys[:5]),
                "Review metadata before distributing files outside your organization.",
            )
        )
    if not metadata:
        findings.append(
            finding(
                "No embedded metadata recognised",
                "info",
                "The built-in parsers found no supported metadata block in this file.",
                "If metadata matters for the case, retain the original file and document the format.",
            )
        )
    lines = [f"Metadata for {path.name}", f"Fields: {len(metadata)}", ""]
    lines += [f"  {key}: {value}" for key, value in list(metadata.items())[:120]]
    if not metadata:
        lines.append("  (no supported metadata blocks found)")
    lines += [
        "",
        "Extraction is read-only and in-process. JPEG/TIFF/PEF EXIF, PNG text and EXIF,",
        "GIF, PDF info dictionaries, Office core properties and MP3 ID3 tags are supported.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={"metadata_fields": len(metadata), "metadata": metadata, "bytes_scanned": len(data)},
        findings=findings,
        metadata={"engine": "built-in metadata parser"},
    )


# =================================================================== Binwalk

# (name, magic bytes, search offset hint). Signatures are plain byte patterns so
# the scanner needs no external library.
SIGNATURES: list[tuple[str, bytes]] = [
    ("gzip compressed data", b"\x1f\x8b\x08"),
    ("Zip archive data", b"PK\x03\x04"),
    ("7-zip archive data", b"7z\xbc\xaf\x27\x1c"),
    ("RAR archive data", b"Rar!\x1a\x07"),
    ("bzip2 compressed data", b"BZh"),
    ("XZ compressed data", b"\xfd7zXZ\x00"),
    ("LZMA compressed data", b"\x5d\x00\x00"),
    ("PNG image", b"\x89PNG\r\n\x1a\n"),
    ("JPEG image", b"\xff\xd8\xff"),
    ("GIF image", b"GIF8"),
    ("PDF document", b"%PDF-"),
    ("ELF executable", b"\x7fELF"),
    ("PE executable", b"MZ"),
    ("Java class file", b"\xca\xfe\xba\xbe"),
    ("SQLite database", b"SQLite format 3\x00"),
    ("Squashfs filesystem", b"hsqs"),
    ("CramFS filesystem", b"\x45\x3d\xcd\x28"),
    ("ISO 9660 filesystem", b"CD001"),
    ("tar archive", b"ustar"),
    ("POSIX tar archive", b"ustar\x0000"),
    ("Certificate (PEM)", b"-----BEGIN CERTIFICATE-----"),
    ("Private key (PEM)", b"-----BEGIN "),
    ("u-boot legacy image", b"\x27\x05\x19\x56"),
    ("Android boot image", b"ANDROID!"),
    ("U-Boot FIT image", b"\xd0\x0d\xfe\xed"),
    ("cpio archive", b"070701"),
    ("Debian package", b"!<arch>\ndebian"),
    ("QCOW disk image", b"QFI\xfb"),
    ("VMware disk image", b"KDMV"),
    ("ISO image", b"BEA01"),
    ("GNU message catalog", b"\xde\x12\x04\x95"),
    ("Microsoft Office document", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),
    ("lz4 stream", b"\x04\x22\x4d\x18"),
    ("zstd stream", b"\x28\xb5\x2f\xfd"),
    ("Zlib stream", b"\x78\x9c"),
    ("Zlib stream (best compression)", b"\x78\xda"),
    ("Zlib stream (no compression)", b"\x78\x01"),
]

SCAN_CHUNK = 4 * 1024 * 1024


def scan_signatures(data: bytes, limit: int = 200) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    window = 1024
    for chunk_start in range(0, len(data), SCAN_CHUNK):
        chunk = data[chunk_start : chunk_start + SCAN_CHUNK + window]
        for name, magic in SIGNATURES:
            position = chunk.find(magic)
            while position >= 0 and len(results) < limit:
                absolute = chunk_start + position
                if (absolute, name) not in seen:
                    seen.add((absolute, name))
                    results.append({"offset": absolute, "description": name})
                position = chunk.find(magic, position + 1)
            if len(results) >= limit:
                break
        if len(results) >= limit:
            break
    results.sort(key=lambda item: item["offset"])
    return results


async def binwalk_scan(ctx: ExecutionContext) -> ToolResult:
    path = ctx.file_path
    if not path or not path.exists():
        raise ToolExecutionError("The uploaded file is no longer available")
    data = path.read_bytes()
    if not data:
        raise ToolExecutionError("The uploaded file is empty")
    await ctx.log("info", "Scanning the sample for embedded signatures with the built-in scanner")
    matches = scan_signatures(data)
    findings: list[dict] = []
    for match in matches[:100]:
        lowered = match["description"].lower()
        if "private key" in lowered or "certificate" in lowered:
            findings.append(
                finding(
                    "Key material found inside the sample",
                    "high",
                    f"{match['description']} starts at offset {match['offset']} (0x{match['offset']:X}).",
                    "Extract and review the key material, and rotate any credential it represents.",
                    evidence=f"offset {match['offset']}",
                )
            )
        elif "executable" in lowered:
            findings.append(
                finding(
                    "Embedded executable content",
                    "medium",
                    f"{match['description']} starts at offset {match['offset']} (0x{match['offset']:X}).",
                    "Carve the content in an isolated environment and analyze it before execution.",
                    evidence=f"offset {match['offset']}",
                )
            )
    lines = [f"Signature scan for {path.name} ({len(data)} bytes)", ""]
    if matches:
        lines += [f"DECIMAL       HEXADECIMAL     DESCRIPTION" for _ in range(1)]
        lines += [f"{item['offset']:<13} 0x{item['offset']:<13X} {item['description']}" for item in matches]
    else:
        lines.append("(no known signatures found)")
    lines += [
        "",
        "Signature scanning only; extraction is disabled because it can produce dangerous",
        "output or decompression bombs. Compressed streams are reported, not unpacked.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "file": path.name,
            "engine": "built-in signature scanner",
            "signatures": len(matches),
            "matches": matches,
            "extraction": "disabled",
        },
        findings=findings,
    )


# ================================================================= CyberChef

CYBERCHEF_OPS: dict[str, str] = {
    "to base64": "base64_encode",
    "from base64": "base64_decode",
    "to hex": "hex_encode",
    "from hex": "hex_decode",
    "to base32": "base32_encode",
    "from base32": "base32_decode",
    "url encode": "url_encode",
    "url decode": "url_decode",
    "rot13": "rot13",
    "md5": "md5",
    "sha1": "sha1",
    "sha256": "sha256",
    "sha512": "sha512",
    "to upper case": "upper",
    "to lower case": "lower",
    "reverse": "reverse",
    "gunzip": "gunzip",
    "zlib inflate": "zlib_inflate",
    "raw inflate": "raw_inflate",
    "strip html tags": "strip_html",
    "remove whitespace": "strip_space",
    "to unix timestamp": "unix_timestamp",
    "from unix timestamp": "from_unix_timestamp",
}


def _op_args(operation: dict[str, Any]) -> list[Any]:
    args = operation.get("args")
    return args if isinstance(args, list) else []


def apply_operation(name: str, value: str, args: list[Any]) -> str:
    handler = CYBERCHEF_OPS.get(name.strip().lower())
    if handler is None:
        supported = ", ".join(sorted(CYBERCHEF_OPS))
        raise ToolExecutionError(
            f"Unsupported recipe operation '{name[:60]}'. Built-in operations: {supported}"
        )
    if handler == "base64_encode":
        return base64.b64encode(value.encode("utf-8", errors="replace")).decode("ascii")
    if handler == "base64_decode":
        try:
            return base64.b64decode(value.strip(), validate=False).decode("utf-8", errors="replace")
        except (binascii.Error, ValueError) as exc:
            raise ToolExecutionError("From Base64 could not decode the input") from exc
    if handler == "hex_encode":
        return value.encode("utf-8", errors="replace").hex()
    if handler == "hex_decode":
        cleaned = re.sub(r"[\s:,-]", "", value)
        if len(cleaned) % 2 or not re.fullmatch(r"[0-9A-Fa-f]*", cleaned):
            raise ToolExecutionError("From Hex requires an even number of hexadecimal characters")
        return bytes.fromhex(cleaned).decode("utf-8", errors="replace")
    if handler == "base32_encode":
        return base64.b32encode(value.encode("utf-8", errors="replace")).decode("ascii")
    if handler == "base32_decode":
        try:
            return base64.b32decode(value.strip().upper(), map01="1").decode("utf-8", errors="replace")
        except (binascii.Error, ValueError) as exc:
            raise ToolExecutionError("From Base32 could not decode the input") from exc
    if handler == "url_encode":
        return quote(value, safe="")
    if handler == "url_decode":
        return unquote(value)
    if handler == "rot13":
        return value.translate(str.maketrans(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
        ))
    if handler in {"md5", "sha1", "sha256", "sha512"}:
        return hashlib.new(handler, value.encode("utf-8", errors="replace")).hexdigest()
    if handler == "upper":
        return value.upper()
    if handler == "lower":
        return value.lower()
    if handler == "reverse":
        return value[::-1]
    if handler == "strip_html":
        return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", value)).strip()
    if handler == "strip_space":
        return re.sub(r"\s+", "", value)
    if handler == "unix_timestamp":
        try:
            return str(int(datetime.fromisoformat(value.strip().replace("Z", "+00:00")).timestamp()))
        except ValueError as exc:
            raise ToolExecutionError("To UNIX Timestamp needs an ISO-8601 date") from exc
    if handler == "from_unix_timestamp":
        try:
            return datetime.fromtimestamp(float(value.strip()), tz=timezone.utc).isoformat()
        except (ValueError, OverflowError, OSError) as exc:
            raise ToolExecutionError("From UNIX Timestamp needs a numeric epoch value") from exc
    if handler in {"gunzip", "zlib_inflate", "raw_inflate"}:
        raw = value.encode("latin-1", errors="replace")
        try:
            if handler == "gunzip":
                return zlib.decompress(raw, 16 + zlib.MAX_WBITS).decode("utf-8", errors="replace")
            if handler == "zlib_inflate":
                return zlib.decompress(raw).decode("utf-8", errors="replace")
            return zlib.decompress(raw, -zlib.MAX_WBITS).decode("utf-8", errors="replace")
        except zlib.error as exc:
            raise ToolExecutionError("The input could not be decompressed") from exc
    raise ToolExecutionError("Unsupported recipe operation")  # pragma: no cover


def validate_recipe(recipe: Any) -> int:
    """Return the number of operations, rejecting unsupported structures."""
    if isinstance(recipe, str):
        if not recipe.strip():
            raise ValueError("The recipe must contain at least one operation")
        return 1
    if isinstance(recipe, dict):
        if not isinstance(recipe.get("op"), str) or not recipe["op"].strip():
            raise ValueError("Each recipe operation needs a non-empty 'op'")
        return 1
    if isinstance(recipe, list):
        if not recipe:
            raise ValueError("The recipe must contain at least one operation")
        if len(recipe) > 20:
            raise ValueError("At most 20 recipe operations may be chained")
        for item in recipe:
            if isinstance(item, str) and item.strip():
                continue
            if isinstance(item, dict) and isinstance(item.get("op"), str) and item["op"].strip():
                continue
            raise ValueError("Unsupported recipe operation")
        return len(recipe)
    raise ValueError("The recipe must be a string, object or array of operations")


def run_recipe(recipe: Any, text: str, output_type: str = "default") -> dict[str, Any]:
    if isinstance(recipe, str):
        operations: list[Any] = [recipe]
    elif isinstance(recipe, dict):
        operations = [recipe]
    elif isinstance(recipe, list):
        operations = recipe
    else:
        raise ToolExecutionError("The recipe must be a string, object or array of operations")
    if not operations:
        raise ToolExecutionError("The recipe must contain at least one operation")
    if len(operations) > 20:
        raise ToolExecutionError("At most 20 recipe operations may be chained")
    result = text
    used: list[str] = []
    for item in operations:
        if isinstance(item, str):
            name, args = item, []
        elif isinstance(item, dict) and isinstance(item.get("op"), str) and item["op"].strip():
            name, args = item["op"], _op_args(item)
        else:
            raise ToolExecutionError("Unsupported recipe operation")
        result = apply_operation(name, result, args)
        used.append(name)
    if output_type == "number":
        try:
            return {"value": float(result), "type": "number"}
        except ValueError:
            return {"value": result, "type": "string"}
    return {"value": result, "type": "string"}


async def cyberchef_bake(ctx: ExecutionContext) -> ToolResult:
    try:
        recipe = json.loads(str(ctx.params["recipe"]))
    except (ValueError, TypeError) as exc:
        raise ToolExecutionError("The recipe must be valid JSON") from exc
    text = str(ctx.params["input"])
    if len(text) > 1_000_000:
        raise ToolExecutionError("Input is limited to 1 MB")
    await ctx.log("info", "Running the recipe with the built-in CyberChef-compatible engine")
    output_type = str(ctx.params.get("output_type", "default"))
    result = run_recipe(recipe, text, output_type)
    rendered = result["value"] if isinstance(result["value"], str) else str(result["value"])
    operations = len(recipe) if isinstance(recipe, list) else 1
    lines = [
        "CyberChef-compatible recipe result (built-in engine)",
        f"Operations: {operations}",
        f"Output type: {result['type']}",
        "",
        rendered[:20000],
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "operations": operations,
            "output_type": result["type"],
            "output": rendered[:20000],
            "output_length": len(rendered),
        },
        metadata={
            "engine": "built-in recipe engine",
            "supported_operations": sorted(CYBERCHEF_OPS),
        },
    )
