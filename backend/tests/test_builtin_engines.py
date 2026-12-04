from __future__ import annotations

import asyncio
import base64
import hashlib
import struct
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.execution.context import ExecutionContext, ToolExecutionError
from app.execution.native import EXECUTORS
from app.execution.native.local_engines import (
    _md4,
    crack_dictionary,
    extract_metadata,
    run_recipe,
    scan_signatures,
    validate_recipe,
)
from app.execution.native.webscanners import fingerprint
from app.tools.registry import TOOLS, get_tool
from app.services.tool_service import compute_availability


def context(tool_id: str, params: dict | None = None, path: Path | None = None, tmp_path: Path | None = None) -> ExecutionContext:
    definition = get_tool(tool_id)
    assert definition is not None
    return ExecutionContext(
        job_id="test-job",
        tool=definition,
        params=params or {},
        target=None,
        user_id="test-user",
        workdir=tmp_path or Path("/tmp"),
        file_path=path,
    )


def run(coroutine):
    return asyncio.run(coroutine)


# ------------------------------------------------------------------ registry


def test_every_registered_tool_is_built_in_and_available() -> None:
    assert not [tool for tool in TOOLS if tool.runtime == "planned"]
    for tool in TOOLS:
        assert tool.runtime in {"native"}, tool.id
        definition = get_tool(tool.id)
        assert definition is not None
        if tool.supports_jobs:
            assert tool.executor in EXECUTORS, tool.id
        status, available, reason = compute_availability(
            type("Row", (), {"id": tool.id, "enabled": True})(), []
        )
        assert status == "available" and available, f"{tool.id}: {reason}"


# ---------------------------------------------------------- password engines


def test_ntlm_md4_vector_matches_known_digest() -> None:
    assert _md4("Password".encode("utf-16-le")).hex() == "a4f49c406510bdcab6824ee7c30fd852"


def test_dictionary_engine_recovers_md5_and_masks_plaintext(tmp_path: Path) -> None:
    target = hashlib.md5(b"password").hexdigest()
    hash_file = tmp_path / "hashes.txt"
    hash_file.write_text(f"user:{target}\n", encoding="utf-8")
    ctx = context("john", {"format": "auto"}, hash_file, tmp_path)
    result = run(EXECUTORS["john"](ctx))
    assert result.summary["format"] == "md5"
    assert result.summary["recovered_count"] == 1
    preview = result.summary["recovered"][0]["plaintext_preview"]
    assert preview.startswith("p") and "*" in preview and "password" not in preview


def test_hashcat_engine_recovers_sha256(tmp_path: Path) -> None:
    hash_file = tmp_path / "hashes.txt"
    hash_file.write_text(hashlib.sha256(b"password").hexdigest() + "\n", encoding="utf-8")
    ctx = context("hashcat", {"mode": "sha256"}, hash_file, tmp_path)
    result = run(EXECUTORS["hashcat"](ctx))
    assert result.summary["recovered_count"] == 1
    assert result.findings and result.findings[0]["severity"] == "high"


def test_dictionary_engine_ignores_unknown_hashes() -> None:
    assert crack_dictionary(["0" * 32], "md5", ["password"]) == []


# -------------------------------------------------------------- local files


def test_binwalk_signature_offsets() -> None:
    data = b"header" + b"\x89PNG\r\n\x1a\n" + b"middle" + b"\x1f\x8b\x08" + b"tail"
    matches = scan_signatures(data)
    assert [match["description"] for match in matches][:2] == ["PNG image", "gzip compressed data"]
    assert matches[0]["offset"] == 6
    assert matches[1]["offset"] == 20


def test_exiftool_parses_png_header_and_text() -> None:
    def chunk(kind: bytes, payload: bytes) -> bytes:
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", 0)

    ihdr = struct.pack(">IIBB", 640, 480, 8, 6) + b"\x00\x00\x00"
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"tEXt", b"Software\x00SudoDesk") + chunk(b"IEND", b"")
    metadata = extract_metadata(png, "sample.png")
    assert metadata["ImageWidth"] == "640"
    assert metadata["ImageHeight"] == "480"
    assert metadata["Software"] == "SudoDesk"


def test_exiftool_parses_pdf_info_dictionary() -> None:
    pdf = b"%PDF-1.7\n1 0 obj << /Title (Quarterly report) /Author (Ada Lovelace) /Producer (SudoDesk) >> endobj"
    metadata = extract_metadata(pdf, "report.pdf")
    assert metadata["Title"] == "Quarterly report"
    assert metadata["Author"] == "Ada Lovelace"


def test_openssl_parses_certificate_in_process(tmp_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.local")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2025, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2030, 1, 1, tzinfo=timezone.utc))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("lab.local")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / "cert.pem"
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    ctx = context("openssl", {"operation": "certificate"}, path, tmp_path)
    result = run(EXECUTORS["openssl"](ctx))
    assert result.summary["subject"].endswith("CN=lab.local")
    assert result.summary["key_bits"] == 2048
    assert result.summary["dns_names"] == ["lab.local"]
    assert result.summary["not_after"].startswith("2030-01-01")


def test_openssl_rejects_unrelated_input(tmp_path: Path) -> None:
    path = tmp_path / "notes.txt"
    path.write_text("not a certificate", encoding="utf-8")
    ctx = context("openssl", {"operation": "certificate"}, path, tmp_path)
    with pytest.raises(ToolExecutionError):
        run(EXECUTORS["openssl"](ctx))


# ------------------------------------------------------------------ CyberChef


def test_recipe_chain_and_output_types() -> None:
    assert run_recipe([{"op": "To Base64"}, {"op": "From Base64"}], "hello")["value"] == "hello"
    assert run_recipe("MD5", "")["value"] == hashlib.md5(b"").hexdigest()
    assert run_recipe([{"op": "From Hex"}], "6869")["value"] == "hi"
    assert run_recipe([{"op": "From UNIX Timestamp"}], "0")["value"].startswith("1970-01-01")


def test_recipe_rejects_unknown_operations_and_empty_recipes() -> None:
    with pytest.raises(ToolExecutionError):
        run_recipe([{"op": "AES Encrypt"}], "data")
    with pytest.raises(ToolExecutionError):
        run_recipe([], "data")
    with pytest.raises(ValueError):
        validate_recipe({"op": ""})


def test_cyberchef_executor_uses_the_builtin_engine(tmp_path: Path) -> None:
    ctx = context("cyberchef", {"input": "abc", "recipe": '["To Base64"]'}, None, tmp_path)
    result = run(EXECUTORS["cyberchef"](ctx))
    assert result.summary["output"] == base64.b64encode(b"abc").decode()


# --------------------------------------------------------------- web engines


def test_fingerprint_detects_server_framework_and_library() -> None:
    headers = {
        "server": "nginx/1.25.3",
        "x-powered-by": "PHP/8.2.10",
        "set-cookie": "PHPSESSID=abc; HttpOnly",
    }
    body = b'<meta name="generator" content="WordPress 6.4"> <script src="/wp-includes/js/jquery/jquery-1.12.4.min.js"></script>'
    technologies = fingerprint(headers, body, ["PHPSESSID=abc; HttpOnly"])
    names = {item["name"]: item.get("version") for item in technologies}
    assert names.get("Nginx") == "1.25.3"
    assert "WordPress" in names
    assert names.get("jQuery") == "1.12.4"
    assert "PHP" in names


def test_nmap_scanner_detects_a_listening_port(tmp_path: Path) -> None:
    async def scenario() -> None:
        server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = int(server.sockets[0].getsockname()[1])
        ctx = context(
            "nmap",
            {"target": "127.0.0.1", "profile": "common", "port_range": str(port)},
            None,
            tmp_path,
        )
        try:
            result = await EXECUTORS["nmap"](ctx)
        finally:
            server.close()
            await server.wait_closed()
        assert result.summary["open_ports"] == 1
        assert result.summary["hosts"][0]["ports"][0]["port"] == port

    asyncio.run(scenario())


def test_traceroute_reports_the_target(tmp_path: Path) -> None:
    ctx = context("traceroute", {"target": "127.0.0.1", "max_hops": 2}, None, tmp_path)
    result = run(EXECUTORS["traceroute"](ctx))
    assert result.summary["address"] == "127.0.0.1"
    assert "reachable" in result.summary


# ------------------------------------------------------------ disk / memory


def test_partition_parser_reads_a_synthetic_mbr(tmp_path: Path) -> None:
    from app.execution.native.diskimage import parse_partitions

    sector = bytearray(512)
    sector[446] = 0x80
    sector[450] = 0x0C
    sector[454:458] = struct.pack("<I", 2048)
    sector[458:462] = struct.pack("<I", 4096)
    sector[510:512] = b"\x55\xaa"
    partitions = parse_partitions(bytes(sector))
    assert partitions[0]["scheme"] == "MBR"
    assert partitions[0]["type"] == "FAT32 (LBA)"
    assert partitions[0]["offset"] == 2048 * 512
    assert partitions[0]["bootable"] is True


def test_memory_triage_flags_tooling_and_network_indicators(tmp_path: Path) -> None:
    image = tmp_path / "memory.raw"
    image.write_bytes(
        b"\x00\x01" + b"mimikatz.exe\x00" + b"powershell.exe -enc AAAA\x00" + b"10.20.30.40\x00"
        + b"http://c2.lab.local/beacon\x00" + b"MZ" + b"\x00" * 58 + struct.pack("<I", 64) + b"PE\x00\x00"
    )
    ctx = context("volatility", {"analysis": "overview"}, image, tmp_path)
    result = run(EXECUTORS["volatility"](ctx))
    assert "mimikatz" in result.summary["suspicious_names"]
    assert "10.20.30.40" in result.summary["ips"]
    assert result.summary["binaries"]["pe_headers"] >= 1
    assert result.findings
