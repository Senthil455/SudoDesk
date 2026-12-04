from __future__ import annotations

import gzip
import hashlib
import io
import ipaddress
import plistlib
import re
import sqlite3
import tarfile
import zipfile
from collections import Counter
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path
from typing import Any
from urllib.parse import quote

from app.execution.context import ExecutionContext, ToolExecutionError, ToolResult, finding
from app.execution.native.files import shannon_entropy

MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_TEXT_BYTES = 20 * 1024 * 1024

DANGEROUS_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".com", ".pif", ".hta", ".vbs",
    ".vbe", ".js", ".jse", ".wsf", ".ps1", ".msi", ".lnk", ".iso", ".img",
    ".jar", ".apk", ".docm", ".xlsm", ".pptm", ".dotm", ".xlam",
}


def _read_file(ctx: ExecutionContext, limit: int = MAX_FILE_BYTES) -> tuple[Path, bytes]:
    path = ctx.file_path
    if not path or not path.exists():
        raise ToolExecutionError("The uploaded file is no longer available")
    size = path.stat().st_size
    if size > limit:
        raise ToolExecutionError(f"The sample exceeds the {limit // (1024 * 1024)} MB analysis limit")
    return path, path.read_bytes()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_name(name: str) -> str:
    return name.replace("\x00", "")[:300]


# -------------------------------------------------------------- email headers

DANGEROUS_ATTACHMENT_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".hta", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".ps1", ".msi", ".lnk", ".iso", ".img", ".jar",
    ".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".ace", ".arj",
}
AUTH_RESULT_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
EMAIL_URL_RE = re.compile(r"https?://[^\s<>\"']{4,300}", re.IGNORECASE)


def _header_address(value: str) -> tuple[str, str]:
    return parseaddr(value)


def analyze_email(raw: bytes) -> dict[str, Any]:
    message = BytesParser(policy=policy.default).parsebytes(raw)
    received = [str(item)[:600] for item in (message.get_all("Received") or [])[:20]]
    auth_results = []
    for header in message.get_all("Authentication-Results") or []:
        for mechanism, result in AUTH_RESULT_RE.findall(str(header)):
            auth_results.append({"mechanism": mechanism.lower(), "result": result.lower()})

    body = ""
    attachments: list[dict[str, Any]] = []
    part_count = 0
    for part in message.walk():
        part_count += 1
        if part_count > 100:
            break
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        if filename:
            extension = Path(str(filename)).suffix.lower()
            attachments.append(
                {
                    "filename": _safe_name(str(filename)),
                    "extension": extension,
                    "content_type": part.get_content_type(),
                    "size_bytes": len(part.get_payload(decode=True) or b""),
                }
            )
            continue
        if disposition == "attachment":
            continue
        if not body and part.get_content_type() == "text/plain" and not part.is_multipart():
            payload = part.get_payload(decode=True)
            if payload:
                body = payload[:32768].decode(part.get_content_charset() or "utf-8", errors="replace")

    from_name, from_address = _header_address(str(message.get("From", "")))
    _, reply_to = _header_address(str(message.get("Reply-To", "")))
    _, return_path = _header_address(str(message.get("Return-Path", "")))
    from_domain = from_address.rsplit("@", 1)[-1].lower() if "@" in from_address else ""
    return_domain = return_path.rsplit("@", 1)[-1].lower() if "@" in return_path else ""
    urls = list(dict.fromkeys(EMAIL_URL_RE.findall(body)))[:50]
    suspicious_urls = [
        url
        for url in urls
        if "@" in url.split("://", 1)[-1].split("/", 1)[0]
        or "xn--" in url.lower()
        or re.match(r"https?://\d{1,3}(?:\.\d{1,3}){3}", url, re.IGNORECASE)
    ]
    return {
        "subject": str(message.get("Subject", ""))[:300],
        "from": {"name": from_name, "address": from_address},
        "reply_to": reply_to,
        "return_path": return_path,
        "to": str(message.get("To", ""))[:500],
        "date": str(message.get("Date", ""))[:120],
        "message_id": str(message.get("Message-ID", ""))[:300],
        "received_count": len(received),
        "received": received,
        "authentication_results": auth_results,
        "from_domain": from_domain,
        "return_path_domain": return_domain,
        "attachments": attachments[:50],
        "body_excerpt": body[:4000],
        "urls": urls,
        "suspicious_urls": suspicious_urls,
        "part_count": part_count,
    }


async def email_header_analyze(ctx: ExecutionContext) -> ToolResult:
    _, data = _read_file(ctx, 10 * 1024 * 1024)
    analysis = analyze_email(data)
    findings: list[dict] = []
    auth = {item["mechanism"]: item["result"] for item in analysis["authentication_results"]}
    for mechanism in ("spf", "dkim", "dmarc"):
        if auth.get(mechanism) in {"fail", "softfail", "permerror", "temperror"}:
            findings.append(
                finding(
                    f"{mechanism.upper()} authentication failed",
                    "high",
                    f"Authentication-Results reports {mechanism}={auth[mechanism]}.",
                    "Treat the message as spoofed unless independent evidence proves the sender is legitimate.",
                )
            )
    if analysis["from_domain"] and analysis["return_path_domain"] and analysis["from_domain"] != analysis["return_path_domain"]:
        findings.append(
            finding(
                "Envelope sender domain differs from the From domain",
                "medium",
                f"From uses {analysis['from_domain']} while Return-Path uses {analysis['return_path_domain']}.",
                "Inspect the message source and confirm the mismatch is expected for legitimate bulk mail.",
            )
        )
    if analysis["reply_to"] and analysis["reply_to"].lower() != analysis["from"]["address"].lower():
        findings.append(
            finding(
                "Reply-To differs from From",
                "medium",
                f"Replies would go to {analysis['reply_to']} instead of {analysis['from']['address'] or 'the sender'}.",
                "Verify the reply address with the sender through an independent channel.",
            )
        )
    display_name = analysis["from"]["name"]
    if "@" in display_name and analysis["from"]["address"] and display_name.lower() != analysis["from"]["address"].lower():
        findings.append(
            finding(
                "Display name contains a different address",
                "high",
                f"The From display name is '{display_name}' but the actual address is {analysis['from']['address']}.",
                "Treat this as a spoofing attempt and report it to the mail security team.",
            )
        )
    for attachment in analysis["attachments"]:
        if attachment["extension"] in DANGEROUS_ATTACHMENT_EXTENSIONS:
            findings.append(
                finding(
                    f"Dangerous attachment: {attachment['filename']}",
                    "high",
                    f"The message carries a {attachment['extension']} attachment.",
                    "Quarantine the attachment and analyse it in an isolated environment before opening.",
                )
            )
    if analysis["suspicious_urls"]:
        findings.append(
            finding(
                "Suspicious links in the message body",
                "medium",
                "The body contains " + str(len(analysis["suspicious_urls"])) + " link(s) with an IP host, punycode or embedded credentials.",
                "Do not click the links; submit them to the security team for reputation analysis.",
                evidence=analysis["suspicious_urls"][0][:300],
            )
        )
    if analysis["received_count"] < 2:
        findings.append(
            finding(
                "Short Received chain",
                "info",
                "The message has fewer than two Received headers, which can indicate direct or forged delivery.",
                "Correlate with mail gateway logs before reaching a conclusion.",
            )
        )

    lines = [
        "Email header and content analysis",
        f"Subject: {analysis['subject'] or '(none)'}",
        f"From: {analysis['from']['name']} <{analysis['from']['address']}>",
        f"Reply-To: {analysis['reply_to'] or '(none)'}",
        f"Return-Path: {analysis['return_path'] or '(none)'}",
        f"Date: {analysis['date'] or '(none)'}",
        f"Message-ID: {analysis['message_id'] or '(none)'}",
        f"Received hops: {analysis['received_count']}",
        "",
        "Authentication results:",
    ]
    lines += [f"  {key.upper()}: {value}" for key, value in auth.items()] or ["  (none)"]
    lines += ["", f"Attachments ({len(analysis['attachments'])}):"]
    lines += [
        f"  {item['filename']} ({item['content_type']}, {item['size_bytes']} bytes)"
        for item in analysis["attachments"]
    ] or ["  (none)"]
    lines += ["", f"URLs ({len(analysis['urls'])}):"]
    lines += [f"  {url[:300]}" for url in analysis["urls"][:20]] or ["  (none)"]
    lines += ["", "Body excerpt:", analysis["body_excerpt"] or "(no text/plain body)"]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={**analysis, "sha256": _sha256(data), "size_bytes": len(data)},
        findings=findings,
    )


# -------------------------------------------------------------------- archives


def _archive_kind(data: bytes) -> str | None:
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06"):
        return "zip"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    if data.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    return None


def _unsafe_member(name: str) -> bool:
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        return True
    return ".." in normalized.split("/")


def _member_extension(name: str) -> str:
    return Path(name.replace("\\", "/")).suffix.lower()


def inspect_zip(data: bytes) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    findings: list[dict] = []
    total_uncompressed = 0
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        infos = archive.infolist()[:1000]
        for info in infos:
            mode = (info.external_attr >> 16) & 0o170000
            entry = {
                "name": _safe_name(info.filename),
                "size": info.file_size,
                "compressed": info.compress_size,
                "encrypted": bool(info.flag_bits & 0x1),
                "symlink": mode == 0o120000,
                "directory": info.is_dir(),
                "unsafe_path": _unsafe_member(info.filename),
            }
            total_uncompressed += info.file_size
            entries.append(entry)
    ratio = (total_uncompressed / len(data)) if data else 0
    unsafe = [entry["name"] for entry in entries if entry["unsafe_path"]]
    symlinks = [entry["name"] for entry in entries if entry["symlink"]]
    encrypted = any(entry["encrypted"] for entry in entries)
    dangerous = [entry["name"] for entry in entries if _member_extension(entry["name"]) in DANGEROUS_EXTENSIONS]
    if unsafe:
        findings.append(
            finding(
                "Archive contains path traversal entries",
                "critical",
                f"{len(unsafe)} entry name(s) use absolute paths or '..' segments: {', '.join(unsafe[:5])}",
                "Do not extract this archive with a naive extractor; sanitize names or inspect it in an isolated environment.",
            )
        )
    if symlinks:
        findings.append(
            finding(
                "Archive contains symbolic links",
                "medium",
                f"{len(symlinks)} symlink entry/entries were found.",
                "Review symlink targets before extraction; they may escape the extraction root.",
            )
        )
    if ratio > 200 and total_uncompressed > 50 * 1024 * 1024:
        findings.append(
            finding(
                "Potential archive bomb",
                "high",
                f"The archive expands to {total_uncompressed} bytes at a ratio of {ratio:.0f}:1.",
                "Do not extract; inspect entry metadata only or use a sandbox with strict quotas.",
            )
        )
    if dangerous:
        findings.append(
            finding(
                "Archive contains executable content",
                "medium",
                f"Executable or macro-enabled entries: {', '.join(dangerous[:5])}",
                "Treat the archive as untrusted and scan extracted content in an isolated environment.",
            )
        )
    return {
        "kind": "zip",
        "entries": entries,
        "entry_count": len(entries),
        "total_uncompressed": total_uncompressed,
        "compression_ratio": round(ratio, 1),
        "encrypted": encrypted,
        "findings": findings,
    }


def inspect_tar(data: bytes) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    findings: list[dict] = []
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
        members = archive.getmembers()[:1000]
        for member in members:
            entry = {
                "name": _safe_name(member.name),
                "size": member.size,
                "type": "symlink" if member.issym() else "hardlink" if member.islnk() else "directory" if member.isdir() else "file",
                "mode": oct(member.mode),
                "setuid": bool(member.mode & 0o4000),
                "unsafe_path": _unsafe_member(member.name),
            }
            total += member.size
            entries.append(entry)
    unsafe = [entry["name"] for entry in entries if entry["unsafe_path"]]
    links = [entry["name"] for entry in entries if entry["type"] in {"symlink", "hardlink"}]
    setuid = [entry["name"] for entry in entries if entry["setuid"]]
    dangerous = [entry["name"] for entry in entries if _member_extension(entry["name"]) in DANGEROUS_EXTENSIONS]
    if unsafe:
        findings.append(
            finding(
                "Tar archive contains path traversal entries",
                "critical",
                f"{len(unsafe)} member name(s) escape the extraction root.",
                "Do not extract with a naive tar command; inspect or sanitize the archive first.",
            )
        )
    if setuid:
        findings.append(
            finding(
                "Archive contains setuid entries",
                "high",
                f"{len(setuid)} member(s) carry the setuid bit: {', '.join(setuid[:5])}",
                "Do not extract onto a production filesystem; preserve modes only in a disposable sandbox.",
            )
        )
    if links:
        findings.append(
            finding(
                "Archive contains links",
                "medium",
                f"{len(links)} symlink or hardlink member(s) were found.",
                "Review link targets before extraction.",
            )
        )
    if dangerous:
        findings.append(
            finding(
                "Archive contains executable content",
                "medium",
                f"Executable entries: {', '.join(dangerous[:5])}",
                "Analyse extracted files only in an isolated environment.",
            )
        )
    return {
        "kind": "tar",
        "entries": entries,
        "entry_count": len(entries),
        "total_uncompressed": total,
        "findings": findings,
    }


async def archive_inspect(ctx: ExecutionContext) -> ToolResult:
    _, data = _read_file(ctx)
    kind = _archive_kind(data)
    if kind is None:
        raise ToolExecutionError(
            "The file does not look like a ZIP, TAR, GZIP, RAR or 7-Zip archive"
        )
    details: dict[str, Any]
    if kind == "zip":
        try:
            details = inspect_zip(data)
        except zipfile.BadZipFile as exc:
            raise ToolExecutionError("The ZIP archive is corrupt or uses an unsupported feature") from exc
    elif kind in {"tar", "gzip"}:
        try:
            details = inspect_tar(data)
        except (tarfile.TarError, OSError, EOFError) as exc:
            if kind == "gzip":
                with gzip.GzipFile(fileobj=io.BytesIO(data)) as handle:
                    name = handle.name
                    size = handle.seek(0, io.SEEK_END)
                details = {
                    "kind": "gzip",
                    "entries": [],
                    "entry_count": 0,
                    "total_uncompressed": size,
                    "findings": [],
                    "embedded_name": name,
                }
            else:
                raise ToolExecutionError("The TAR archive could not be read") from exc
    else:
        details = {
            "kind": kind,
            "entries": [],
            "entry_count": 0,
            "findings": [
                finding(
                    f"{kind.upper()} archive support is metadata-only",
                    "info",
                    f"The sample is a {kind.upper()} archive. This tool cannot enumerate its entries.",
                    "Use Binwalk for signature analysis or inspect the archive in a disposable analysis environment.",
                )
            ],
            "total_uncompressed": None,
        }

    lines = [
        f"Archive inspection ({details['kind'].upper()})",
        f"SHA-256: {_sha256(data)}",
        f"Archive size: {len(data)} bytes",
        f"Entries: {details['entry_count']}",
    ]
    if details.get("total_uncompressed") is not None:
        lines.append(f"Declared uncompressed size: {details['total_uncompressed']} bytes")
    if details.get("compression_ratio") is not None:
        lines.append(f"Compression ratio: {details['compression_ratio']}:1")
    lines.append("Encrypted: " + str(bool(details.get("encrypted"))))
    lines.append("")
    lines.append("Entries (first 200, extraction disabled):")
    for entry in details["entries"][:200]:
        flags = []
        if entry.get("unsafe_path"):
            flags.append("UNSAFE-PATH")
        if entry.get("symlink") or entry.get("type") in {"symlink", "hardlink"}:
            flags.append("LINK")
        if entry.get("encrypted"):
            flags.append("ENCRYPTED")
        if entry.get("setuid"):
            flags.append("SETUID")
        suffix = f"  [{' '.join(flags)}]" if flags else ""
        lines.append(f"  {entry['name']} ({entry.get('size', 0)} bytes){suffix}")
    if not details["entries"]:
        lines.append("  (no entries available)")
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "kind": details["kind"],
            "sha256": _sha256(data),
            "size_bytes": len(data),
            "entry_count": details["entry_count"],
            "total_uncompressed": details.get("total_uncompressed"),
            "compression_ratio": details.get("compression_ratio"),
            "encrypted": bool(details.get("encrypted")),
            "entries": details["entries"][:300],
        },
        findings=details["findings"],
        metadata={"extraction": "disabled"},
    )


# ---------------------------------------------------------------------- SQLite

SENSITIVE_COLUMN_MARKERS = (
    "password", "passwd", "secret", "token", "api_key", "apikey", "private_key",
    "ssn", "social_security", "credit_card", "card_number", "cvv", "session",
    "salt", "hash",
)


def _quote_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def inspect_sqlite(path: Path) -> dict[str, Any]:
    uri = f"file:{quote(str(path))}?mode=ro&immutable=1"
    connection = sqlite3.connect(uri, uri=True, timeout=5)
    connection.execute("PRAGMA query_only = ON")
    try:
        rows = connection.execute(
            "SELECT name, type, sql FROM sqlite_master "
            "WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' "
            "ORDER BY name LIMIT 100"
        ).fetchall()
        tables = []
        findings: list[dict] = []
        for name, kind, sql in rows:
            try:
                columns = connection.execute(f"PRAGMA table_info({_quote_identifier(name)})").fetchall()
            except sqlite3.Error:
                columns = []
            try:
                count = connection.execute(
                    f"SELECT COUNT(*) FROM {_quote_identifier(name)}"
                ).fetchone()[0]
            except sqlite3.Error:
                count = None
            sensitive = [
                column[1]
                for column in columns
                if any(marker in str(column[1]).lower() for marker in SENSITIVE_COLUMN_MARKERS)
            ]
            tables.append(
                {
                    "name": str(name),
                    "type": str(kind),
                    "columns": [
                        {"name": column[1], "type": column[2], "not_null": bool(column[3]), "pk": bool(column[5])}
                        for column in columns[:100]
                    ],
                    "row_count": count,
                    "sensitive_columns": sensitive,
                }
            )
            if sensitive:
                findings.append(
                    finding(
                        f"Sensitive columns in table '{name}'",
                        "medium",
                        "Columns that commonly hold credentials or personal data: " + ", ".join(sensitive[:10]),
                        "Confirm the database is encrypted at rest and access is limited to the application.",
                    )
                )
        return {"tables": tables, "findings": findings}
    finally:
        connection.close()


async def sqlite_inspect(ctx: ExecutionContext) -> ToolResult:
    path, data = _read_file(ctx)
    if not data.startswith(b"SQLite format 3\x00"):
        raise ToolExecutionError("The uploaded file is not a SQLite database")
    try:
        details = inspect_sqlite(path)
    except sqlite3.DatabaseError as exc:
        raise ToolExecutionError("The SQLite database could not be read") from exc
    lines = [
        "SQLite database inspection (read-only)",
        f"SHA-256: {_sha256(data)}",
        f"Size: {len(data)} bytes",
        f"Tables/views: {len(details['tables'])}",
        "",
    ]
    for table in details["tables"]:
        lines.append(f"{table['type'].upper()} {table['name']} ({table['row_count']} rows)")
        for column in table["columns"]:
            flags = " PK" if column["pk"] else ""
            lines.append(f"  {column['name']} {column['type']}{flags}")
        if table["sensitive_columns"]:
            lines.append("  sensitive columns: " + ", ".join(table["sensitive_columns"][:10]))
    if not details["tables"]:
        lines.append("(no user tables found)")
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "sha256": _sha256(data),
            "size_bytes": len(data),
            "table_count": len(details["tables"]),
            "tables": details["tables"],
        },
        findings=details["findings"],
        metadata={"mode": "read-only"},
    )


# ---------------------------------------------------------------------- Office

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def inspect_office(data: bytes) -> dict[str, Any]:
    findings: list[dict] = []
    if data.startswith(OLE_MAGIC):
        findings.append(
            finding(
                "Legacy OLE document format",
                "info",
                "The file is a legacy OLE/Compound File container (for example .doc or .xls).",
                "Macro analysis for legacy formats requires a dedicated oletools worker; treat the file as untrusted.",
            )
        )
        return {"format": "ole", "macros": [], "external_targets": [], "embedded_objects": [], "findings": findings}

    if not (data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06")):
        raise ToolExecutionError("The file is not an OOXML (ZIP) or legacy OLE document")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ToolExecutionError("The OOXML container is corrupt") from exc
    with archive:
        names = archive.namelist()
        lower_names = [name.lower() for name in names]
        if "[content_types].xml" not in lower_names:
            raise ToolExecutionError("The upload is a ZIP file but not an OOXML document")
        macros = [name for name in names if name.lower().endswith("vbaproject.bin")]
        embedded = [name for name in names if "embeddings/" in name.lower()]
        external_targets: list[str] = []
        for name in names:
            if not name.lower().endswith(".rels"):
                continue
            try:
                raw = archive.read(name)[:262144]
            except (KeyError, RuntimeError, zipfile.BadZipFile):
                continue
            text = raw.decode("utf-8", errors="replace")
            for match in re.finditer(r'<Relationship\b[^>]*>', text):
                element = match.group(0)
                if re.search(r'TargetMode\s*=\s*"External"', element, re.IGNORECASE):
                    target = re.search(r'Target\s*=\s*"([^"]{1,500})"', element)
                    if target:
                        external_targets.append(target.group(1))
        external_targets = list(dict.fromkeys(external_targets))[:50]
        if macros:
            findings.append(
                finding(
                    "Office document contains VBA macros",
                    "high",
                    "Macro project parts were found: " + ", ".join(macros[:5]),
                    "Do not enable content. Analyse the macro source in an isolated environment.",
                )
            )
        if external_targets:
            findings.append(
                finding(
                    "Office document references external content",
                    "medium",
                    f"{len(external_targets)} external relationship(s) were found, which can pull remote templates or payloads.",
                    "Block external content in the Office trust center and review the targets.",
                    evidence=external_targets[0][:300],
                )
            )
        if embedded:
            findings.append(
                finding(
                    "Office document contains embedded objects",
                    "medium",
                    f"{len(embedded)} embedded object(s) were found: {', '.join(embedded[:5])}",
                    "Extract and analyse embedded objects only in a disposable sandbox.",
                )
            )
    return {
        "format": "ooxml",
        "macros": macros,
        "external_targets": external_targets,
        "embedded_objects": embedded[:50],
        "findings": findings,
    }


async def office_macro_scan(ctx: ExecutionContext) -> ToolResult:
    _, data = _read_file(ctx, 25 * 1024 * 1024)
    details = inspect_office(data)
    lines = [
        f"Office document analysis ({details['format']})",
        f"SHA-256: {_sha256(data)}",
        f"VBA macro parts: {len(details['macros'])}",
        f"External relationships: {len(details['external_targets'])}",
        f"Embedded objects: {len(details['embedded_objects'])}",
        "",
    ]
    lines += [f"  macro: {name}" for name in details["macros"][:20]]
    lines += [f"  external: {target[:300]}" for target in details["external_targets"][:20]]
    lines += [f"  embedded: {name}" for name in details["embedded_objects"][:20]]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={"sha256": _sha256(data), **{k: v for k, v in details.items() if k != "findings"}},
        findings=details["findings"],
        metadata={"extraction": "disabled"},
    )


# ------------------------------------------------------------------------- PDF

PDF_TOKENS = {
    "javascript": b"/JavaScript",
    "js": b"/JS",
    "open_action": b"/OpenAction",
    "additional_action": b"/AA",
    "launch": b"/Launch",
    "embedded_file": b"/EmbeddedFile",
    "rich_media": b"/RichMedia",
    "xfa": b"/XFA",
    "acro_form": b"/AcroForm",
    "encrypt": b"/Encrypt",
    "object_stream": b"/ObjStm",
    "uri": b"/URI",
}


def inspect_pdf(data: bytes) -> dict[str, Any]:
    counts = {key: data.count(token) for key, token in PDF_TOKENS.items()}
    version = data[5:8].decode("ascii", errors="replace") if data.startswith(b"%PDF-") else ""
    producer = re.search(rb"/Producer\s*\(([^)]{0,300})\)", data)
    creator = re.search(rb"/Creator\s*\(([^)]{0,300})\)", data)
    uris = list(
        dict.fromkeys(
            match.decode("utf-8", errors="replace")
            for match in re.findall(rb"/URI\s*\(([^)]{0,300})\)", data)[:30]
        )
    )
    findings: list[dict] = []
    if counts["javascript"] or counts["js"]:
        findings.append(
            finding(
                "PDF contains JavaScript",
                "high",
                "JavaScript actions were found in the document structure.",
                "Open the document only in a sandboxed viewer with JavaScript disabled.",
            )
        )
    if counts["launch"]:
        findings.append(
            finding(
                "PDF contains a Launch action",
                "high",
                "A Launch action can start an external application or file.",
                "Treat the document as malicious and analyse it in an isolated environment.",
            )
        )
    if counts["embedded_file"]:
        findings.append(
            finding(
                "PDF contains embedded files",
                "medium",
                f"{counts['embedded_file']} embedded-file marker(s) were found.",
                "Extract and scan embedded objects only in a disposable sandbox.",
            )
        )
    if counts["open_action"] or counts["additional_action"]:
        findings.append(
            finding(
                "PDF uses automatic actions",
                "medium",
                "OpenAction or additional-action entries may run when the document opens or a page is viewed.",
                "Disable automatic actions in the viewer and inspect the document in a sandbox.",
            )
        )
    return {
        "version": version,
        "token_counts": counts,
        "producer": producer.group(1).decode("latin-1", errors="replace")[:200] if producer else None,
        "creator": creator.group(1).decode("latin-1", errors="replace")[:200] if creator else None,
        "uri_count": len(uris),
        "uris": uris[:20],
        "findings": findings,
    }


async def pdf_inspect(ctx: ExecutionContext) -> ToolResult:
    _, data = _read_file(ctx)
    if not data.startswith(b"%PDF-"):
        raise ToolExecutionError("The uploaded file is not a PDF document")
    details = inspect_pdf(data)
    findings = list(details["findings"])
    if details["token_counts"]["object_stream"]:
        findings.append(
            finding(
                "PDF uses compressed object streams",
                "info",
                "Object streams can hide keywords from simple string analysis.",
                "Perform structural parsing with a dedicated PDF analysis tool if the document is suspicious.",
            )
        )
    if details["token_counts"]["encrypt"]:
        findings.append(
            finding(
                "PDF is encrypted",
                "info",
                "The document declares encryption; content may not be fully inspectable.",
                "Obtain the password through an authorized channel or analyse the encrypted container.",
            )
        )
    lines = [
        f"PDF structure inspection (version {details['version'] or 'unknown'})",
        f"SHA-256: {_sha256(data)}",
        f"Producer: {details['producer'] or '(none)'}",
        f"Creator: {details['creator'] or '(none)'}",
        f"URI actions: {details['uri_count']}",
        "",
        "Token counts:",
    ]
    lines += [f"  {key:<18} {value}" for key, value in details["token_counts"].items()]
    lines += ["", "URI targets:"]
    lines += [f"  {uri[:300]}" for uri in details["uris"]] or ["  (none)"]
    lines += ["", "This is pattern-based inspection and does not decode compressed object streams."]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={"sha256": _sha256(data), **{k: v for k, v in details.items() if k != "findings"}},
        findings=findings,
    )


# ------------------------------------------------------------------------- IOCs

IOC_URL_RE = re.compile(r"https?://[^\s<>\"'\]\[}{]{4,300}", re.IGNORECASE)
IOC_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}")
IOC_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
IOC_DOMAIN_RE = re.compile(
    r"(?<![@\w.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:com|net|org|io|co|dev|app|cloud|info|biz|ru|cn|uk|de|fr|nl|eu|us|ca|au|jp|in|br|"
    r"top|xyz|online|site|shop|club|live|icu|tk|ml|ga|cf|gq|link|click|zip|mov)\b",
    re.IGNORECASE,
)
IOC_HASH_PATTERNS = {
    "md5": re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{32}(?![A-Fa-f0-9])"),
    "sha1": re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{40}(?![A-Fa-f0-9])"),
    "sha256": re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{64}(?![A-Fa-f0-9])"),
}
IOC_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def _defang(value: str) -> str:
    return value.replace("http", "hxxp").replace(".", "[.]").replace("@", "[at]")


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def extract_iocs(text: str) -> dict[str, list[str]]:
    urls = [url.rstrip(".,);") for url in IOC_URL_RE.findall(text)]
    emails = IOC_EMAIL_RE.findall(text)
    ips = [ip for ip in IOC_IPV4_RE.findall(text) if _valid_ip(ip)]
    domains = [domain.rstrip(".") for domain in IOC_DOMAIN_RE.findall(text)]
    hashes = {
        kind: [match.lower() for match in pattern.findall(text)]
        for kind, pattern in IOC_HASH_PATTERNS.items()
    }
    cves = [cve.upper() for cve in IOC_CVE_RE.findall(text)]
    all_hosts = {url.split("://", 1)[-1].split("/", 1)[0].split(":")[0].lower() for url in urls}
    # Domains that are only hosts of already-listed URLs are still useful but
    # deduplicate the list so reports stay readable.
    domains = list(dict.fromkeys([*domains, *sorted(all_hosts)]))
    return {
        "urls": list(dict.fromkeys(urls))[:100],
        "domains": [domain for domain in dict.fromkeys(domains) if domain][:100],
        "emails": list(dict.fromkeys(emails))[:100],
        "ipv4": list(dict.fromkeys(ips))[:100],
        "md5": list(dict.fromkeys(hashes["md5"]))[:100],
        "sha1": list(dict.fromkeys(hashes["sha1"]))[:100],
        "sha256": list(dict.fromkeys(hashes["sha256"]))[:100],
        "cves": list(dict.fromkeys(cves))[:100],
    }


async def ioc_extract(ctx: ExecutionContext) -> ToolResult:
    _, data = _read_file(ctx, MAX_TEXT_BYTES)
    text = data.decode("utf-8", errors="replace")
    iocs = extract_iocs(text)
    total = sum(len(values) for values in iocs.values())
    lines = [
        "Indicator extraction",
        f"SHA-256: {_sha256(data)}",
        f"Total indicators: {total}",
        "",
        "Defanged indicators (safe to paste into reports):",
    ]
    for kind, values in iocs.items():
        lines.append(f"{kind.upper()} ({len(values)}):")
        lines += [f"  {_defang(value)}" for value in values[:30]] or ["  (none)"]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "sha256": _sha256(data),
            "counts": {kind: len(values) for kind, values in iocs.items()},
            "indicators": iocs,
        },
        findings=[
            finding(
                "Indicators of compromise extracted",
                "info",
                f"{total} indicator(s) were extracted from the sample.",
                "Enrich the defanged indicators with threat-intelligence sources before blocking them.",
            )
        ],
        metadata={"defanged": True},
    )


# --------------------------------------------------------------------- entropy


def _hex_preview(data: bytes) -> str:
    return data.hex()


async def entropy_map(ctx: ExecutionContext) -> ToolResult:
    _, data = _read_file(ctx)
    if not data:
        raise ToolExecutionError("The uploaded file is empty")
    overall = shannon_entropy(data)
    chunk_size = 4096
    chunks = [data[offset : offset + chunk_size] for offset in range(0, len(data), chunk_size)]
    high_chunks = 0
    values = []
    for chunk in chunks:
        value = shannon_entropy(chunk)
        values.append(value)
        if value >= 7.2 and len(chunk) >= 1024:
            high_chunks += 1
    high_ratio = high_chunks / len(chunks) if chunks else 0
    counts = Counter(data)
    top_bytes = counts.most_common(10)
    printable = sum(1 for byte in data if 32 <= byte < 127 or byte in b"\r\n\t")
    null_ratio = counts.get(0, 0) / len(data)
    embedded = {
        "pe": data.count(b"MZ"),
        "elf": data.count(b"\x7fELF"),
        "zip": data.count(b"PK\x03\x04"),
    }
    findings: list[dict] = []
    if overall >= 7.2:
        findings.append(
            finding(
                "High overall entropy",
                "medium",
                f"Entropy is {overall} bits/byte, which often indicates packing or encryption.",
                "Treat the sample as potentially packed or encrypted and analyse it in an isolated environment.",
            )
        )
    if high_ratio >= 0.5 and len(data) > chunk_size:
        findings.append(
            finding(
                "Large high-entropy regions",
                "medium",
                f"{high_chunks} of {len(chunks)} 4 KB chunks ({high_ratio * 100:.0f}%) are at or above 7.2 bits/byte.",
                "Inspect the sample with a disassembler or unpacking workflow if it should contain code.",
            )
        )
    if embedded["pe"] > 1 or (embedded["pe"] and not data.startswith(b"MZ")):
        findings.append(
            finding(
                "Embedded executable signatures",
                "medium",
                f"The sample contains {embedded['pe']} MZ marker(s), suggesting embedded PE content.",
                "Carve and analyse embedded executables only in a disposable sandbox.",
            )
        )

    lines = [
        "Entropy and content profile",
        f"SHA-256: {_sha256(data)}",
        f"Size: {len(data)} bytes",
        f"Overall entropy: {overall} bits/byte",
        f"High-entropy 4 KB chunks: {high_chunks}/{len(chunks)} ({high_ratio * 100:.0f}%)",
        f"Printable/whitespace ratio: {printable / len(data) * 100:.1f}%",
        f"Null byte ratio: {null_ratio * 100:.1f}%",
        f"Embedded signatures: PE={embedded['pe']} ELF={embedded['elf']} ZIP={embedded['zip']}",
        "",
        "Most frequent bytes:",
    ]
    lines += [f"  0x{_hex_preview(bytes([byte]))}  {count} occurrences" for byte, count in top_bytes]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "sha256": _sha256(data),
            "size_bytes": len(data),
            "entropy": overall,
            "chunk_size": chunk_size,
            "chunks": len(chunks),
            "high_entropy_chunks": high_chunks,
            "high_entropy_ratio": round(high_ratio, 3),
            "printable_ratio": round(printable / len(data), 3),
            "null_ratio": round(null_ratio, 3),
            "embedded_signatures": embedded,
        },
        findings=findings,
    )


# ------------------------------------------------------------------------ logs

ACCESS_LOG_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r"(?P<status>\d{3}) (?P<size>\S+)"
)
AUTH_FAIL_RE = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
AUTH_INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")
SUSPICIOUS_PATHS = (
    "/.env", "/.git", "/wp-login", "/wp-admin", "/phpmyadmin", "/adminer", "/etc/passwd",
    "../", "..%2f", "/actuator", "/console", "/manager/html", "/xmlrpc.php", "/shell",
    "/cgi-bin/", "/vendor/phpunit", "/.aws/", "/server-status",
)
SCANNER_AGENTS = ("sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei", "dirbuster", "gobuster", "wpscan")


def analyze_access_log(text: str) -> dict[str, Any]:
    entries = []
    unparsed = 0
    for line in text.splitlines()[:50000]:
        match = ACCESS_LOG_RE.match(line)
        if not match:
            unparsed += 1
            continue
        entries.append(
            {
                "ip": match.group("ip"),
                "method": match.group("method"),
                "path": match.group("path")[:300],
                "status": int(match.group("status")),
            }
        )
    ip_counts = Counter(entry["ip"] for entry in entries)
    path_counts = Counter(entry["path"] for entry in entries)
    status_counts = Counter(entry["status"] for entry in entries)
    auth_failures = Counter(entry["ip"] for entry in entries if entry["status"] in {401, 403})
    not_found = Counter(entry["ip"] for entry in entries if entry["status"] == 404)
    suspicious = [
        entry for entry in entries
        if any(marker in entry["path"].lower() for marker in SUSPICIOUS_PATHS)
    ]
    scanners = [
        line[:300]
        for line in text.splitlines()[:50000]
        if any(agent in line.lower() for agent in SCANNER_AGENTS)
    ]
    findings: list[dict] = []
    for ip, count in auth_failures.most_common(5):
        if count >= 20:
            findings.append(
                finding(
                    "Repeated authentication failures from one address",
                    "medium",
                    f"{ip} produced {count} HTTP 401/403 responses.",
                    "Rate-limit and block the source if the traffic is not legitimate; confirm credentials were not guessed.",
                    evidence=ip,
                )
            )
    for ip, count in not_found.most_common(5):
        if count >= 50:
            findings.append(
                finding(
                    "Directory enumeration pattern",
                    "low",
                    f"{ip} generated {count} HTTP 404 responses.",
                    "Rate-limit the source and review whether any probed paths exist.",
                    evidence=ip,
                )
            )
    if suspicious:
        findings.append(
            finding(
                "Requests for sensitive paths",
                "medium",
                f"{len(suspicious)} request(s) targeted sensitive or administrative paths.",
                "Confirm the paths are protected and block the source if the traffic is malicious.",
                evidence=", ".join(sorted({entry["path"] for entry in suspicious})[:8]),
            )
        )
    if scanners:
        findings.append(
            finding(
                "Automated scanner user agent observed",
                "medium",
                f"{len(scanners)} request(s) used a known scanner signature.",
                "Review the requests and block the source if scanning was not authorized.",
            )
        )
    if status_counts.get(500, 0) >= 10:
        findings.append(
            finding(
                "Server error spike",
                "low",
                f"{status_counts[500]} HTTP 500 responses were observed.",
                "Review application logs for the underlying fault.",
            )
        )
    return {
        "format": "access",
        "entries": len(entries),
        "unparsed": unparsed,
        "unique_ips": len(ip_counts),
        "top_ips": ip_counts.most_common(10),
        "top_paths": path_counts.most_common(10),
        "status_counts": dict(sorted(status_counts.items())),
        "auth_failures": auth_failures.most_common(10),
        "not_found": not_found.most_common(10),
        "suspicious_paths": sorted({entry["path"] for entry in suspicious})[:30],
        "scanner_requests": len(scanners),
        "findings": findings,
    }


def analyze_auth_log(text: str) -> dict[str, Any]:
    failures = Counter()
    users_by_ip: dict[str, set[str]] = {}
    invalid_users = Counter()
    accepted = 0
    for line in text.splitlines()[:50000]:
        match = AUTH_FAIL_RE.search(line)
        if match:
            ip = match.group("ip")
            user = match.group("user")
            failures[ip] += 1
            users_by_ip.setdefault(ip, set()).add(user)
            continue
        match = AUTH_INVALID_RE.search(line)
        if match:
            invalid_users[match.group("user")] += 1
            continue
        if "Accepted password for" in line or "Accepted publickey for" in line:
            accepted += 1
    findings: list[dict] = []
    for ip, count in failures.most_common(5):
        if count >= 10:
            findings.append(
                finding(
                    "SSH brute-force attempts",
                    "high",
                    f"{ip} produced {count} failed SSH password attempts.",
                    "Block the source, disable password authentication in favour of keys and review successful logins.",
                    evidence=ip,
                )
            )
        users = users_by_ip.get(ip, set())
        if len(users) >= 5:
            findings.append(
                finding(
                    "Password spraying pattern",
                    "high",
                    f"{ip} tried {len(users)} distinct usernames.",
                    "Block the source and enforce MFA; review authentication logs for any success.",
                    evidence=ip,
                )
            )
    if invalid_users:
        findings.append(
            finding(
                "Invalid usernames attempted",
                "low",
                f"{sum(invalid_users.values())} attempts used usernames that do not exist.",
                "Disable password authentication where possible to reduce username enumeration value.",
            )
        )
    return {
        "format": "auth",
        "failed_attempts": sum(failures.values()),
        "failed_by_ip": failures.most_common(10),
        "distinct_users_by_ip": {ip: len(users) for ip, users in list(users_by_ip.items())[:20]},
        "invalid_users": invalid_users.most_common(10),
        "accepted_logins": accepted,
        "findings": findings,
    }


async def log_analyzer(ctx: ExecutionContext) -> ToolResult:
    _, data = _read_file(ctx, MAX_TEXT_BYTES)
    text = data.decode("utf-8", errors="replace")
    access_lines = sum(1 for line in text.splitlines()[:2000] if ACCESS_LOG_RE.match(line))
    auth_lines = sum(1 for line in text.splitlines()[:2000] if AUTH_FAIL_RE.search(line) or AUTH_INVALID_RE.search(line))
    if access_lines == 0 and auth_lines == 0:
        raise ToolExecutionError(
            "No supported web access or SSH authentication log lines were detected"
        )
    details = analyze_access_log(text) if access_lines >= auth_lines else analyze_auth_log(text)
    lines = [f"Log analysis ({details['format']})", ""]
    if details["format"] == "access":
        lines += [
            f"Parsed requests: {details['entries']} (unparsed lines: {details['unparsed']})",
            f"Unique client IPs: {details['unique_ips']}",
            f"Status distribution: {details['status_counts']}",
            "",
            "Top client IPs:",
        ]
        lines += [f"  {ip}  {count}" for ip, count in details["top_ips"]]
        lines += ["", "Top paths:"]
        lines += [f"  {path}  {count}" for path, count in details["top_paths"]]
        lines += ["", "Suspicious paths:"]
        lines += [f"  {path}" for path in details["suspicious_paths"]] or ["  (none)"]
    else:
        lines += [
            f"Failed attempts: {details['failed_attempts']}",
            f"Accepted logins: {details['accepted_logins']}",
            "",
            "Failures by source:",
        ]
        lines += [f"  {ip}  {count}" for ip, count in details["failed_by_ip"]] or ["  (none)"]
        lines += ["", "Distinct usernames by source:"]
        lines += [f"  {ip}  {count}" for ip, count in details["distinct_users_by_ip"].items()] or ["  (none)"]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={**{k: v for k, v in details.items() if k != "findings"}, "sha256": _sha256(data)},
        findings=details["findings"],
    )


# ---------------------------------------------------------------------- plists

PLIST_PERSISTENCE_KEYS = {"RunAtLoad", "KeepAlive", "StartInterval", "StartCalendarInterval", "LaunchOnlyOnce"}
CREDENTIAL_KEY_MARKERS = ("password", "passwd", "secret", "token", "apikey", "api_key", "privatekey", "credential")


def inspect_plist(data: bytes) -> dict[str, Any]:
    try:
        value = plistlib.loads(data)
    except (plistlib.InvalidFileException, ValueError, OverflowError) as exc:
        raise ToolExecutionError("The file is not a valid property list") from exc
    keys: list[str] = []
    interesting: dict[str, Any] = {}
    credential_keys: list[str] = []
    depth_limit = 6

    def walk(node: Any, depth: int, prefix: str) -> None:
        if depth > depth_limit or len(keys) >= 500:
            return
        if isinstance(node, dict):
            for key, item in list(node.items())[:200]:
                name = str(key)[:100]
                keys.append(name)
                if name in PLIST_PERSISTENCE_KEYS:
                    interesting[name] = item if isinstance(item, (bool, int, str)) else type(item).__name__
                if any(marker in name.lower() for marker in CREDENTIAL_KEY_MARKERS):
                    credential_keys.append(name)
                walk(item, depth + 1, f"{prefix}.{name}")
        elif isinstance(node, (list, tuple)):
            for item in node[:100]:
                walk(item, depth + 1, prefix)
        elif isinstance(node, str) and prefix.endswith("ProgramArguments"):
            interesting.setdefault("ProgramArguments", []).append(node[:300])

    walk(value, 0, "")
    findings: list[dict] = []
    arguments = interesting.get("ProgramArguments") or []
    if isinstance(arguments, str):
        arguments = [arguments]
    if any(any(marker in str(arg).lower() for marker in ("/bin/sh", "/bin/bash", "curl", "wget", "osascript", "python")) for arg in arguments):
        findings.append(
            finding(
                "Property list launches a shell or downloader",
                "high",
                "ProgramArguments contains shell or download commands: " + ", ".join(str(a)[:120] for a in arguments[:4]),
                "Treat the file as a persistence attempt and investigate the source before deployment.",
            )
        )
    if any(key in interesting for key in ("RunAtLoad", "KeepAlive", "StartInterval", "StartCalendarInterval")):
        findings.append(
            finding(
                "Launchd persistence keys present",
                "medium",
                "The property list contains launchd scheduling or keep-alive keys.",
                "Confirm the agent/daemon is authorized and review its program path.",
            )
        )
    if credential_keys:
        findings.append(
            finding(
                "Credential-like keys in property list",
                "high",
                "Keys that commonly store secrets were found: " + ", ".join(sorted(set(credential_keys))[:10]),
                "Rotate any exposed secrets and move them to the platform keychain or a secret manager.",
            )
        )
    return {
        "top_level_type": type(value).__name__,
        "key_count": len(keys),
        "keys": keys[:200],
        "persistence_keys": interesting,
        "credential_keys": sorted(set(credential_keys))[:50],
        "findings": findings,
    }


async def plist_inspect(ctx: ExecutionContext) -> ToolResult:
    _, data = _read_file(ctx, 10 * 1024 * 1024)
    details = inspect_plist(data)
    lines = [
        "Property list inspection",
        f"SHA-256: {_sha256(data)}",
        f"Top-level type: {details['top_level_type']}",
        f"Keys observed: {details['key_count']}",
        "",
        "Persistence-related values:",
    ]
    lines += [f"  {key}: {value}" for key, value in details["persistence_keys"].items()] or ["  (none)"]
    lines += ["", "Credential-like keys: " + (", ".join(details["credential_keys"]) or "(none)")]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={"sha256": _sha256(data), **{k: v for k, v in details.items() if k != "findings"}},
        findings=details["findings"],
    )


# ------------------------------------------------------------------ XML/XXE

XML_EXTERNAL_RE = re.compile(r"<!ENTITY\s+[^>]*\b(?:SYSTEM|PUBLIC)\b", re.IGNORECASE)
XML_ENTITY_RE = re.compile(r"<!ENTITY\b", re.IGNORECASE)
XML_DOCTYPE_RE = re.compile(r"<!DOCTYPE\b", re.IGNORECASE)
XML_PARAM_RE = re.compile(r"<!ENTITY\s+%\s+", re.IGNORECASE)
XINCLUDE_RE = re.compile(r"<xi:include\b", re.IGNORECASE)


async def xml_entity_scan(ctx: ExecutionContext) -> ToolResult:
    _, data = _read_file(ctx, 5 * 1024 * 1024)
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", errors="replace")
    else:
        text = data.decode("utf-8", errors="replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    doctype = bool(XML_DOCTYPE_RE.search(text))
    entities = len(XML_ENTITY_RE.findall(text))
    external = len(XML_EXTERNAL_RE.findall(text))
    parameters = len(XML_PARAM_RE.findall(text))
    xinclude = bool(XINCLUDE_RE.search(text))
    looks_xml = bool(re.search(r"<\?xml\b|<[A-Za-z][\w:.-]*(\s|>|/)", text[:4096]))
    if not looks_xml and not doctype:
        raise ToolExecutionError("The uploaded file does not look like XML")
    findings: list[dict] = []
    if external:
        findings.append(
            finding(
                "XML external entity declarations",
                "high",
                f"{external} external entity declaration(s) were found.",
                "Reject DTDs in the parser configuration (disable external entities and DTD processing).",
            )
        )
    if parameters:
        findings.append(
            finding(
                "XML parameter entities",
                "medium",
                "Parameter entity declarations can expand into further external entities.",
                "Disable DTD processing entirely for untrusted documents.",
            )
        )
    if entities:
        findings.append(
            finding(
                "XML entity declarations",
                "medium" if not external else "info",
                f"{entities} entity declaration(s) were found, a prerequisite for entity-expansion attacks.",
                "Limit entity expansion and disable DTDs unless the document type requires them.",
            )
        )
    if xinclude:
        findings.append(
            finding(
                "XInclude directive present",
                "medium",
                "The document uses XInclude, which can load external resources during processing.",
                "Disable XInclude processing or restrict it to trusted local resources.",
            )
        )
    lines = [
        "XML entity and DTD inspection",
        f"SHA-256: {_sha256(data)}",
        f"DOCTYPE present: {doctype}",
        f"Entity declarations: {entities} (external: {external}, parameter: {parameters})",
        f"XInclude: {xinclude}",
        "",
        "The document is pattern-scanned only and is never parsed with entity expansion enabled.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "sha256": _sha256(data),
            "doctype": doctype,
            "entities": entities,
            "external_entities": external,
            "parameter_entities": parameters,
            "xinclude": xinclude,
        },
        findings=findings,
    )
