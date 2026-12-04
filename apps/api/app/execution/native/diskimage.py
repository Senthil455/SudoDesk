"""Built-in disk-image and memory-image analysis.

The FAT/GPT partition parser and the memory triage engine are implemented in
pure Python so disk and memory evidence can be examined without Sleuth Kit,
Autopsy or Volatility being installed on the host.
"""

from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path
from typing import Any

from app.execution.context import ExecutionContext, ToolExecutionError, ToolResult, finding

MAX_IMAGE_BYTES = 2 * 1024 * 1024 * 1024
DANGEROUS_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".com", ".pif", ".hta", ".vbs", ".js",
    ".ps1", ".msi", ".lnk", ".iso", ".jar", ".apk", ".sh", ".elf", ".sys", ".drv",
}

# ===================================================== partition + FAT parsing

MBR_PARTITION_TYPES = {
    0x01: "FAT12", 0x04: "FAT16 (<32 MB)", 0x05: "Extended (CHS)", 0x06: "FAT16 (>32 MB)",
    0x07: "NTFS/exFAT", 0x0B: "FAT32 (CHS)", 0x0C: "FAT32 (LBA)", 0x0E: "FAT16 (LBA)",
    0x0F: "Extended (LBA)", 0x82: "Linux swap", 0x83: "Linux", 0x8E: "Linux LVM",
    0xAF: "HFS/HFS+", 0xEE: "GPT protective", 0xEF: "EFI system",
    0xA5: "FreeBSD", 0xA6: "OpenBSD", 0xA9: "NetBSD",
}

GPT_TYPE_HINTS = {
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI system",
    "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Microsoft basic data",
    "e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft reserved",
    "0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux filesystem",
    "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux swap",
}

FAT_ATTRS = {0x01: "read-only", 0x02: "hidden", 0x04: "system", 0x08: "volume-label", 0x10: "directory", 0x20: "archive"}


def _guid(raw: bytes) -> str:
    if len(raw) < 16:
        return "unknown"
    d1 = int.from_bytes(raw[0:4], "little")
    d2 = int.from_bytes(raw[4:6], "little")
    d3 = int.from_bytes(raw[6:8], "little")
    d4 = raw[8:10].hex()
    d5 = raw[10:16].hex()
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4}-{d5}"


def parse_partitions(data: bytes) -> list[dict[str, Any]]:
    partitions: list[dict[str, Any]] = []
    if len(data) >= 512 and data[510:512] == b"\x55\xaa":
        for index in range(4):
            entry = data[446 + index * 16 : 462 + index * 16]
            if len(entry) < 16:
                continue
            boot, ptype = entry[0], entry[4]
            start_lba = struct.unpack("<I", entry[8:12])[0]
            sectors = struct.unpack("<I", entry[12:16])[0]
            if ptype == 0 or sectors == 0:
                continue
            partitions.append(
                {
                    "index": index + 1,
                    "scheme": "MBR",
                    "type": MBR_PARTITION_TYPES.get(ptype, f"type 0x{ptype:02x}"),
                    "bootable": boot == 0x80,
                    "offset": start_lba * 512,
                    "size": sectors * 512,
                }
            )
    if len(data) >= 1024 and data[512:520] == b"EFI PART":
        header = data[512:1024]
        entry_lba = struct.unpack("<Q", header[72:80])[0]
        count = min(struct.unpack("<I", header[80:84])[0], 128)
        entry_size = struct.unpack("<I", header[84:88])[0] or 128
        base = entry_lba * 512
        for index in range(count):
            entry = data[base + index * entry_size : base + (index + 1) * entry_size]
            if len(entry) < 48:
                break
            type_guid = _guid(entry[0:16])
            if type_guid == "00000000-0000-0000-0000-000000000000":
                continue
            first_lba = struct.unpack("<Q", entry[32:40])[0]
            last_lba = struct.unpack("<Q", entry[40:48])[0]
            partitions.append(
                {
                    "index": index + 1,
                    "scheme": "GPT",
                    "type": GPT_TYPE_HINTS.get(type_guid, type_guid),
                    "guid": type_guid,
                    "offset": first_lba * 512,
                    "size": max(0, (last_lba - first_lba + 1) * 512),
                }
            )
    if not partitions and len(data) >= 512 and data[510:512] == b"\x55\xaa":
        partitions.append({"index": 0, "scheme": "none", "type": "whole image", "offset": 0, "size": len(data)})
    return partitions


def _fat_geometry(data: bytes, offset: int) -> dict[str, Any] | None:
    boot = data[offset : offset + 512]
    if len(boot) < 512 or boot[510:512] != b"\x55\xaa":
        return None
    bytes_per_sector = struct.unpack("<H", boot[11:13])[0]
    sectors_per_cluster = boot[13]
    reserved = struct.unpack("<H", boot[14:16])[0]
    fat_count = boot[16]
    root_entries = struct.unpack("<H", boot[17:19])[0]
    total16 = struct.unpack("<H", boot[19:21])[0]
    fat_size16 = struct.unpack("<H", boot[22:24])[0]
    total32 = struct.unpack("<I", boot[32:36])[0]
    fat_size32 = struct.unpack("<I", boot[36:40])[0]
    if bytes_per_sector not in (512, 1024, 2048, 4096) or sectors_per_cluster not in (1, 2, 4, 8, 16, 32, 64, 128):
        return None
    total_sectors = total16 or total32
    fat_sectors = fat_size16 or fat_size32
    if not total_sectors or not fat_sectors or not fat_count:
        return None
    data_sectors = total_sectors - (reserved + fat_count * fat_sectors + (root_entries * 32) // bytes_per_sector)
    cluster_count = data_sectors // sectors_per_cluster if sectors_per_cluster else 0
    if cluster_count <= 0:
        return None
    if cluster_count < 4085:
        fat_type = 12
    elif cluster_count < 65525:
        fat_type = 16
    else:
        fat_type = 32
    root_cluster = struct.unpack("<I", boot[44:48])[0] if fat_type == 32 else None
    return {
        "bytes_per_sector": bytes_per_sector,
        "sectors_per_cluster": sectors_per_cluster,
        "reserved": reserved,
        "fat_count": fat_count,
        "root_entries": root_entries,
        "total_sectors": total_sectors,
        "fat_sectors": fat_sectors,
        "fat_type": fat_type,
        "root_cluster": root_cluster,
        "label": boot[43:54].decode("ascii", errors="replace").strip("\x00 ") if fat_type != 12 else boot[54:62].decode("ascii", errors="replace").strip("\x00 "),
        "data_start": offset + (reserved + fat_count * fat_sectors) * bytes_per_sector,
        "root_dir_offset": offset + (reserved + fat_count * fat_sectors) * bytes_per_sector,
        "cluster_bytes": sectors_per_cluster * bytes_per_sector,
    }


class FatReader:
    def __init__(self, data: bytes, offset: int) -> None:
        self.data = data
        geometry = _fat_geometry(data, offset)
        if geometry is None:
            raise ValueError("no FAT filesystem found")
        self.geometry = geometry
        self.offset = offset
        fats = geometry["fat_count"]
        fat_start = offset + geometry["reserved"] * geometry["bytes_per_sector"]
        fat_end = fat_start + geometry["fat_sectors"] * geometry["bytes_per_sector"]
        self.fat = data[fat_start:fat_end]
        del fats

    def _next_cluster(self, cluster: int) -> int | None:
        fat_type = self.geometry["fat_type"]
        if fat_type == 12:
            position = cluster + cluster // 2
            if position + 1 >= len(self.fat):
                return None
            value = struct.unpack_from("<H", self.fat, position)[0]
            value = value >> 4 if cluster & 1 else value & 0x0FFF
            return None if value >= 0x0FF8 else value
        if fat_type == 16:
            position = cluster * 2
            if position + 1 >= len(self.fat):
                return None
            value = struct.unpack_from("<H", self.fat, position)[0]
            return None if value >= 0xFFF8 else value
        position = cluster * 4
        if position + 3 >= len(self.fat):
            return None
        value = struct.unpack_from("<I", self.fat, position)[0] & 0x0FFFFFFF
        return None if value >= 0x0FFFFFF8 else value

    def cluster_bytes(self, cluster: int) -> bytes:
        start = self.geometry["data_start"] + (cluster - 2) * self.geometry["cluster_bytes"]
        return self.data[start : start + self.geometry["cluster_bytes"]]

    def read_chain(self, cluster: int, limit: int) -> bytes:
        chunks: list[bytes] = []
        seen: set[int] = set()
        while cluster and cluster not in seen and cluster >= 2 and len(chunks) * self.geometry["cluster_bytes"] < limit:
            seen.add(cluster)
            chunks.append(self.cluster_bytes(cluster))
            following = self._next_cluster(cluster)
            if following is None:
                break
            cluster = following
        return b"".join(chunks)

    def read_directory(self, cluster: int | None, limit: int = 4096) -> list[dict[str, Any]]:
        if cluster is None:
            start = self.geometry["root_dir_offset"]
            raw = self.data[start : start + self.geometry["root_entries"] * 32]
        else:
            raw = self.read_chain(cluster, limit * 32)
        return parse_directory_entries(raw)

    def walk(self, limit: int = 1000, only_deleted: bool = False) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        root_cluster = self.geometry["root_cluster"] if self.geometry["fat_type"] == 32 else None
        queue: list[tuple[int | None, str, int]] = [(root_cluster, "/", 0)]
        attached: set[int] = set()
        while queue and len(results) < limit:
            cluster, prefix, depth = queue.pop(0)
            if depth > 8:
                continue
            try:
                entries = self.read_directory(cluster)
            except (ValueError, struct.error):
                continue
            for entry in entries:
                if entry["name"] in {".", ".."} or entry.get("volume_label"):
                    continue
                path = f"{prefix}{entry['name']}".replace("//", "/")
                if entry["directory"] and not entry["deleted"]:
                    if entry["cluster"] and entry["cluster"] not in attached:
                        attached.add(entry["cluster"])
                        queue.append((entry["cluster"], path + "/", depth + 1))
                    continue
                if only_deleted and not entry["deleted"]:
                    continue
                results.append({**entry, "path": path})
                if len(results) >= limit:
                    break
        return results


def parse_directory_entries(raw: bytes) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    long_name: list[str] = []
    for position in range(0, len(raw) - 31, 32):
        chunk = raw[position : position + 32]
        if chunk[0] == 0x00:
            break
        attributes = chunk[11]
        if attributes == 0x0F:
            part = chunk[1:11] + chunk[14:26] + chunk[28:32]
            try:
                text = part.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
            except UnicodeDecodeError:
                text = ""
            if text:
                long_name.insert(0, text)
            continue
        deleted = chunk[0] == 0xE5
        raw_name = chunk[0:8].decode("latin-1", errors="replace").strip()
        extension = chunk[8:11].decode("latin-1", errors="replace").strip()
        if deleted:
            raw_name = "_" + raw_name[1:] if raw_name else raw_name
        if long_name:
            name = "".join(long_name)
            long_name = []
        else:
            name = f"{raw_name}.{extension}" if extension else raw_name
        if not name.strip("_ "):
            continue
        cluster = struct.unpack("<H", chunk[26:28])[0] | (struct.unpack("<H", chunk[20:22])[0] << 16)
        size = struct.unpack("<I", chunk[28:32])[0]
        entries.append(
            {
                "name": name[:255],
                "size": size,
                "deleted": deleted,
                "directory": bool(attributes & 0x10),
                "volume_label": bool(attributes & 0x08),
                "attributes": [label for bit, label in FAT_ATTRS.items() if attributes & bit],
                "cluster": cluster,
            }
        )
    return entries


async def autopsy_analyze(ctx: ExecutionContext) -> ToolResult:
    path = ctx.file_path
    if not path or not path.exists():
        raise ToolExecutionError("The uploaded image is no longer available")
    size = path.stat().st_size
    if size == 0:
        raise ToolExecutionError("The uploaded image is empty")
    if size > MAX_IMAGE_BYTES:
        raise ToolExecutionError("The image exceeds the 2 GB analysis limit")
    operation = str(ctx.params.get("operation", "file-list"))
    if operation not in {"file-list", "deleted", "partitions"}:
        raise ToolExecutionError("Unsupported disk analysis operation")
    data = path.read_bytes()
    await ctx.log("info", f"Parsing the {size / (1024 * 1024):.1f} MB image with the built-in FAT/GPT parser")

    partitions = parse_partitions(data)
    if operation == "partitions":
        lines = [f"Partition table for {path.name}", ""]
        for part in partitions:
            lines.append(
                f"  #{part['index']}  {part['scheme']:<4} {part['type']:<22} offset {part['offset']}  size {part['size']}"
            )
        if not partitions:
            lines.append("  (no MBR/GPT partition table recognised)")
        ctx.output.add("\n".join(lines) + "\n")
        return ToolResult(
            summary={"operation": operation, "partitions": partitions, "partition_count": len(partitions)},
            metadata={"engine": "built-in MBR/GPT parser"},
        )

    containers = [part["offset"] for part in partitions if part["scheme"] != "none"] or [0]
    entries: list[dict[str, Any]] = []
    used_offset = None
    for offset in containers:
        try:
            reader = FatReader(data, offset)
        except (ValueError, struct.error):
            continue
        used_offset = offset
        entries = reader.walk(limit=2000, only_deleted=operation == "deleted")
        if entries:
            break
    if used_offset is None:
        raise ToolExecutionError(
            "No FAT12/16/32 filesystem was found in the image. The built-in parser supports "
            "FAT images and MBR/GPT partition tables; use the 'partitions' operation to inspect others."
        )

    deleted = [entry for entry in entries if entry["deleted"]]
    suspicious = [
        entry
        for entry in entries
        if Path(entry["path"].replace("\\", "/")).suffix.lower() in DANGEROUS_EXTENSIONS
    ]
    deleted_executables = [entry for entry in deleted if entry in suspicious]
    findings: list[dict] = []
    if deleted_executables:
        findings.append(
            finding(
                "Deleted executable files in the disk image",
                "high",
                f"{len(deleted_executables)} deleted executable/script entry/entries were listed: "
                + ", ".join(entry["path"][:120] for entry in deleted_executables[:5]),
                "Carve and hash the deleted content in a forensic workstation before drawing conclusions.",
                evidence=deleted_executables[0]["path"][:300],
            )
        )
    if suspicious:
        findings.append(
            finding(
                "Executable content present in the image",
                "info",
                f"{len(suspicious)} executable/script file(s) were listed.",
                "Review provenance and hashes for the listed executables.",
            )
        )
    if deleted:
        findings.append(
            finding(
                "Deleted entries recoverable",
                "low",
                f"{len(deleted)} deleted filesystem entry/entries were listed.",
                "Preserve the image and capture deleted content with a validated forensic workflow.",
            )
        )

    lines = [
        f"Disk listing for {path.name} (operation: {operation})",
        f"Partition offsets inspected: {', '.join(str(offset) for offset in containers)}",
        f"Entries listed: {len(entries)}",
        f"Deleted entries: {len(deleted)}",
        "",
    ]
    for entry in entries[:300]:
        marker = " (deleted)" if entry["deleted"] else ""
        kind = "DIR " if entry["directory"] else "FILE"
        lines.append(f"  {kind} {entry['path']}{marker}")
    if not entries:
        lines.append("  (no directory entries were parsed)")
    lines += [
        "",
        "Parsing is read-only. FAT12/16/32 filesystems and MBR/GPT tables are supported;",
        "NTFS, ext4 and other filesystems are reported instead of being guessed at.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "operation": operation,
            "entry_count": len(entries),
            "deleted_count": len(deleted),
            "entries": entries[:500],
            "partitions": partitions,
        },
        findings=findings,
        metadata={"engine": "built-in FAT parser"},
    )


# ============================================================= memory triage

SUSPICIOUS_PROCESS_NAMES = (
    "mimikatz", "psexec", "procdump", "meterpreter", "ncat", "nc.exe", "pwdump",
    "lazagne", "cobaltstrike", "cobalt strike", "beacon.exe", "winpeas", "bloodhound",
    "rubeus", "sharphound", "crackmapexec", "impacket", "powershell_ise",
)

ASCII_STRING_RE = re.compile(rb"[\x20-\x7e]{4,200}")
UTF16_STRING_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,200}")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"\bhttps?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}", re.I)
PROCESS_RE = re.compile(r"([A-Za-z0-9_.\- ]{2,60}\.exe)", re.I)
USER_AGENT_RE = re.compile(r"(Mozilla/[\d.]+ \([^)]{3,120}\))")
COMMAND_RE = re.compile(r"(?:cmd\.exe|powershell(?:\.exe)?)\s+[^\x00]{0,120}", re.I)


def extract_strings(data: bytes, limit: int = 20000) -> list[str]:
    found: list[str] = []
    for match in ASCII_STRING_RE.finditer(data):
        found.append(match.group().decode("latin-1", errors="replace"))
        if len(found) >= limit:
            return found
    for match in UTF16_STRING_RE.finditer(data):
        text = match.group().decode("utf-16-le", errors="replace")
        if text.strip():
            found.append(text)
            if len(found) >= limit:
                break
    return found


def analyze_strings(strings: list[str]) -> dict[str, Any]:
    ips: set[str] = set()
    urls: set[str] = set()
    processes: dict[str, int] = {}
    commands: set[str] = set()
    agents: set[str] = set()
    suspicious: set[str] = set()
    lowered_blob = "\n".join(strings).lower()
    for text in strings:
        for ip in IP_RE.findall(text):
            if not ip.startswith(("0.", "255.")) and not ip.endswith(".0.0"):
                ips.add(ip)
        for url in URL_RE.findall(text):
            urls.add(url[:200])
        for process in PROCESS_RE.findall(text):
            name = process.strip()
            if 3 <= len(name) <= 60:
                processes[name] = processes.get(name, 0) + 1
        for command in COMMAND_RE.findall(text):
            commands.add(command.strip()[:120])
        for agent in USER_AGENT_RE.findall(text):
            agents.add(agent[:120])
    for name in SUSPICIOUS_PROCESS_NAMES:
        if name in lowered_blob:
            suspicious.add(name)
    ranked = sorted(processes.items(), key=lambda item: (-item[1], item[0]))[:60]
    return {
        "ips": sorted(ips)[:100],
        "urls": sorted(urls)[:100],
        "processes": [{"name": name, "occurrences": count} for name, count in ranked],
        "commands": sorted(commands)[:50],
        "user_agents": sorted(agents)[:25],
        "suspicious_names": sorted(suspicious),
    }


def count_binaries(data: bytes) -> dict[str, int]:
    pe = 0
    elf = 0
    position = data.find(b"MZ")
    while position >= 0 and pe < 5000:
        if data[position + 0x3C : position + 0x40] and len(data) >= position + 0x40:
            try:
                pe_offset = struct.unpack_from("<I", data, position + 0x3C)[0]
                if data[position + pe_offset : position + pe_offset + 4] == b"PE\x00\x00":
                    pe += 1
            except struct.error:
                pass
        position = data.find(b"MZ", position + 2)
    elf = data.count(b"\x7fELF")
    return {"pe_headers": pe, "elf_headers": elf}


async def volatility_scan(ctx: ExecutionContext) -> ToolResult:
    path = ctx.file_path
    if not path or not path.exists():
        raise ToolExecutionError("The memory image is no longer available")
    size = path.stat().st_size
    if size == 0:
        raise ToolExecutionError("The memory image is empty")
    if size > MAX_IMAGE_BYTES:
        raise ToolExecutionError("The image exceeds the 2 GB analysis limit")
    analysis = str(ctx.params.get("analysis", "processes"))
    if analysis not in {"processes", "network", "artifacts", "overview"}:
        raise ToolExecutionError("Unsupported memory analysis")
    await ctx.log("info", f"Triaging the {size / (1024 * 1024):.1f} MB memory image with the built-in engine")
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    strings = extract_strings(data)
    summary_data = analyze_strings(strings)
    binaries = count_binaries(data)

    findings: list[dict] = []
    if summary_data["suspicious_names"]:
        findings.append(
            finding(
                "Known offensive tooling names in memory",
                "high",
                "String triage found names associated with credential theft or remote execution: "
                + ", ".join(summary_data["suspicious_names"]),
                "Correlate with process paths and parent processes, and isolate the host if confirmed.",
                evidence=", ".join(summary_data["suspicious_names"]),
            )
        )
    if binaries["pe_headers"] > 20:
        findings.append(
            finding(
                "Large number of executable images resident in memory",
                "info",
                f"{binaries['pe_headers']} PE header signature(s) were found in the image.",
                "Review the executable list against the expected build baseline.",
            )
        )
    if summary_data["commands"]:
        findings.append(
            finding(
                "Command-line fragments recovered",
                "medium",
                "Memory contains shell command fragments: " + "; ".join(summary_data["commands"][:3]),
                "Review the originating process and user context for unauthorized execution.",
                evidence=summary_data["commands"][0][:200],
            )
        )

    lines = [
        "Memory image triage (built-in engine)",
        f"Image: {path.name} ({size} bytes)",
        f"SHA-256: {digest}",
        f"Strings extracted: {len(strings)}",
        f"PE headers: {binaries['pe_headers']}; ELF headers: {binaries['elf_headers']}",
        f"Process name candidates: {len(summary_data['processes'])}",
    ]
    if analysis in {"processes", "overview"}:
        lines += ["", "Process name candidates (string-derived):"]
        lines += [f"  {item['name']} (x{item['occurrences']})" for item in summary_data["processes"][:40]] or ["  (none)"]
    if analysis in {"network", "overview"}:
        lines += ["", f"IPv4 addresses: {len(summary_data['ips'])}"]
        lines += [f"  {ip}" for ip in summary_data["ips"][:40]] or ["  (none)"]
        lines += ["", f"URLs: {len(summary_data['urls'])}"]
        lines += [f"  {url}" for url in summary_data["urls"][:25]] or ["  (none)"]
    if analysis in {"artifacts", "overview"}:
        lines += ["", "Suspicious tooling names:"]
        lines += [f"  {name}" for name in summary_data["suspicious_names"]] or ["  (none)"]
        lines += ["", "Command-line fragments:"]
        lines += [f"  {item}" for item in summary_data["commands"][:15]] or ["  (none)"]
        lines += ["", "User-agent strings:"]
        lines += [f"  {item}" for item in summary_data["user_agents"][:10]] or ["  (none)"]
    lines += [
        "",
        "This is string and header triage, not a Volatility plugin run. It recovers names,",
        "addresses and artefacts from the image; it does not reconstruct kernel structures.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "analysis": analysis,
            "image_bytes": size,
            "sha256": digest,
            "strings": len(strings),
            "binaries": binaries,
            **summary_data,
        },
        findings=findings,
        metadata={"engine": "built-in memory triage"},
    )
