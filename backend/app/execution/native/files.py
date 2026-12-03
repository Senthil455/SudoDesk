from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path

from app.execution.context import ExecutionContext, ToolExecutionError, ToolResult, finding
from app.execution.native.commands import build_binwalk_command, build_exiftool_command

SIGNATURES: list[tuple[bytes, str, set[str]]] = [
    (b"\x7fELF", "ELF executable", {".elf", ".so", ".bin", ""}),
    (b"MZ", "PE / DOS executable", {".exe", ".dll", ".sys", ".bin", ""}),
    (b"%PDF-", "PDF document", {".pdf"}),
    (b"\x89PNG\r\n\x1a\n", "PNG image", {".png"}),
    (b"\xff\xd8\xff", "JPEG image", {".jpg", ".jpeg"}),
    (b"GIF87a", "GIF image", {".gif"}),
    (b"GIF89a", "GIF image", {".gif"}),
    (b"PK\x03\x04", "ZIP archive / Office document", {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".odt"}),
    (b"\x1f\x8b", "Gzip compressed data", {".gz", ".tgz"}),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", {".7z"}),
    (b"Rar!\x1a\x07", "RAR archive", {".rar"}),
    (b"SQLite format 3\x00", "SQLite database", {".sqlite", ".sqlite3", ".db"}),
    (b"\xca\xfe\xba\xbe", "Mach-O / Java class", {".class", ".macho"}),
    (b"\xcf\xfa\xed\xfe", "Mach-O executable", {".macho", ".bin", ""}),
    (b"wOFF", "WOFF font", {".woff"}),
    (b"wOF2", "WOFF2 font", {".woff2"}),
    (b"\x00asm", "WebAssembly module", {".wasm"}),
]

URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}")
IP_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL_RE = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
INTERESTING_STRINGS = [
    b"password",
    b"secret",
    b"token",
    b"api_key",
    b"private",
    b"BEGIN RSA PRIVATE KEY",
    b"BEGIN OPENSSH PRIVATE KEY",
]


def detect_type(head: bytes, extension: str) -> tuple[str, str | None]:
    for signature, label, extensions in SIGNATURES:
        if head.startswith(signature):
            return label, None if extension in extensions else extension or None
    if head.startswith(b"#!"):
        return "Script (shebang)", None
    sample = head[:2048]
    if sample and all(byte in b"\r\n\t" or 32 <= byte < 127 or byte >= 128 for byte in sample):
        return "Text data", None
    return "Unknown binary data", None


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return round(-sum((count / length) * math.log2(count / length) for count in counts.values()), 3)


async def file_hash(ctx: ExecutionContext) -> ToolResult:
    path = ctx.file_path
    if not path or not path.exists():
        raise ToolExecutionError("The uploaded file is no longer available")
    digests = {"sha256": hashlib.sha256(), "sha1": hashlib.sha1(), "md5": hashlib.md5()}
    size = 0
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            size += len(chunk)
            for digest in digests.values():
                digest.update(chunk)
    results = {name: digest.hexdigest() for name, digest in digests.items()}
    ctx.output.add(
        f"File hashes ({size} bytes)\n\n"
        f"SHA-256: {results['sha256']}\nSHA-1:   {results['sha1']}\nMD5:     {results['md5']}\n\n"
        "SHA-256 is recommended for integrity evidence. MD5 and SHA-1 are compatibility digests only.\n"
    )
    return ToolResult(
        summary={"size_bytes": size, "hashes": results},
        metadata={"hash_algorithms": list(results)},
    )


async def file_analyzer(ctx: ExecutionContext) -> ToolResult:
    path = ctx.file_path
    if not path or not path.exists():
        raise ToolExecutionError("The uploaded file is no longer available")
    size = path.stat().st_size
    if size > 50 * 1024 * 1024:
        raise ToolExecutionError("The sample exceeds the 50 MB analysis limit")
    data = path.read_bytes()
    head = data[:4096]
    extension = path.suffix.lower()
    detected, mismatch_extension = detect_type(head, extension)
    entropy = shannon_entropy(data)

    sha256 = hashlib.sha256(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()

    strings_sample: list[str] = []
    for match in re.finditer(rb"[\x20-\x7e]{4,}", data):
        value = match.group().decode("ascii", errors="ignore")
        if len(value) > 160:
            value = value[:157] + "..."
        strings_sample.append(value)
        if len(strings_sample) >= 60:
            break

    urls = sorted({m.decode("ascii", errors="ignore") for m in URL_RE.findall(data)})[:15]
    ips = sorted({m.decode("ascii", errors="ignore") for m in IP_RE.findall(data)})[:15]
    emails = sorted({m.decode("ascii", errors="ignore") for m in EMAIL_RE.findall(data)})[:15]
    indicators = [s.decode() for s in INTERESTING_STRINGS if s.lower() in data.lower()]

    lines = [
        f"SudoDesk file analysis",
        f"Size: {size} bytes",
        f"Detected type: {detected}",
        f"Declared extension: {extension or '(none)'}",
        f"Shannon entropy: {entropy} bits/byte",
        "",
        f"SHA-256: {sha256}",
        f"SHA-1:   {sha1}",
        f"MD5:     {md5}",
        "",
        f"URLs ({len(urls)}):",
        *([f"  {u}" for u in urls] or ["  (none)"]),
        f"IP addresses ({len(ips)}):",
        *([f"  {ip}" for ip in ips] or ["  (none)"]),
        f"Email addresses ({len(emails)}):",
        *([f"  {e}" for e in emails] or ["  (none)"]),
        "",
        "Interesting keywords: " + (", ".join(indicators) if indicators else "none"),
        "",
        "Printable strings (sample):",
        *[f"  {s}" for s in strings_sample[:40]],
    ]
    ctx.output.add("\n".join(lines) + "\n")

    findings: list[dict] = []
    if mismatch_extension:
        findings.append(
            finding(
                "File extension does not match detected content",
                "medium",
                f"The file claims extension '{extension}' but its magic bytes indicate {detected}.",
                "Treat mismatched file types as suspicious and verify provenance before opening.",
            )
        )
    if indicators:
        findings.append(
            finding(
                "Sensitive keywords present in file content",
                "low",
                "The sample contains one or more keywords commonly associated with credentials or secrets: "
                + ", ".join(indicators),
                "Review the sample in an isolated environment and avoid exposing any discovered credentials.",
            )
        )
    if ("ZIP archive" in detected or "Gzip" in detected) and entropy > 7.5:
        findings.append(
            finding(
                "High-entropy compressed content",
                "info",
                f"Entropy is {entropy} bits/byte in a compressed container. Content may be packed or encrypted.",
                "Inspect the archive with extraction disabled or in a disposable analysis environment.",
            )
        )

    summary = {
        "size_bytes": size,
        "detected_type": detected,
        "declared_extension": extension or None,
        "extension_mismatch": bool(mismatch_extension),
        "entropy": entropy,
        "hashes": {"sha256": sha256, "sha1": sha1, "md5": md5},
        "urls": urls,
        "ip_addresses": ips,
        "emails": emails,
        "keywords": indicators,
        "strings_sample": strings_sample[:40],
    }
    return ToolResult(summary=summary, findings=findings)


async def exiftool_scan(ctx: ExecutionContext) -> ToolResult:
    path = ctx.file_path
    if not path or not path.exists():
        raise ToolExecutionError("The uploaded file is no longer available")
    output = await ctx.run_command(build_exiftool_command(path), timeout=60)
    # ExifTool is invoked with -j; parse its JSON stdout (not SudoDesk log lines).
    start = output.find("[")
    end = output.rfind("]")
    metadata: dict[str, str] = {}
    if start >= 0 and end > start:
        try:
            records = json.loads(output[start : end + 1])
            if isinstance(records, list) and records:
                raw = records[0]
                for key, value in list(raw.items())[:120]:
                    if key in {"SourceFile", "Directory", "FileName"}:
                        continue
                    metadata[str(key)[:100]] = str(value)[:500]
        except (ValueError, TypeError):
            metadata = {}
    summary = {"metadata_fields": len(metadata), "metadata": metadata}
    findings = []
    gps_keys = [k for k in metadata if k.lower().startswith("gps") or "location" in k.lower()]
    if gps_keys:
        findings.append(
            finding(
                "Embedded geolocation metadata",
                "low",
                "The file contains GPS or location fields that may expose where it was created.",
                "Strip metadata before publishing files if location privacy matters.",
            )
        )
    private_keys = [k for k in metadata if "author" in k.lower() or "creator" in k.lower() or "owner" in k.lower()]
    if private_keys:
        findings.append(
            finding(
                "Author or owner metadata present",
                "info",
                "Document metadata identifies an author or owner: " + ", ".join(private_keys[:5]),
                "Review metadata before distributing files outside your organization.",
            )
        )
    return ToolResult(summary=summary, findings=findings)


async def binwalk_scan(ctx: ExecutionContext) -> ToolResult:
    path = ctx.file_path
    if not path or not path.exists():
        raise ToolExecutionError("The uploaded file is no longer available")
    await ctx.run_command(build_binwalk_command(path), timeout=120)
    return ToolResult(summary={"file": path.name, "engine": "Binwalk", "extraction": "disabled"})
