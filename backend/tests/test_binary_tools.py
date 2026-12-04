from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.core.config import settings
from app.execution.context import ExecutionContext
from app.execution.native import EXECUTORS
from app.execution.native.binary_tools import (
    parse_fls_output,
    parse_hashcat_outfile,
    parse_msf_search,
    parse_openssl_output,
    parse_pot_file,
    parse_volatility_output,
    parse_zap_report,
    validate_recipe,
)
from app.execution.native.commands import (
    AUTOPSY_OPERATIONS,
    HASHCAT_MODES,
    JOHN_FORMATS,
    VOLATILITY_PLUGINS,
    WORDLIST_PATH,
    build_hashcat_command,
    build_john_command,
    build_msf_search_command,
    build_openssl_command,
    build_sleuthkit_command,
    build_volatility_command,
    build_zap_command,
)
from app.tools.registry import get_tool


def ctx_for(tool_id: str, params: dict, workdir: Path, file_path: Path | None = None) -> ExecutionContext:
    tool = get_tool(tool_id)
    assert tool is not None
    return ExecutionContext(
        job_id="test-job",
        tool=tool,
        params=params,
        target=None,
        user_id="test-user",
        workdir=workdir,
        file_path=file_path,
        timeout_seconds=60,
    )


def fake_binary(tmp_path: Path, name: str, body: str) -> None:
    path = tmp_path / name
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(0o755)


def test_wordlist_bundle_is_present_and_nonempty() -> None:
    assert WORDLIST_PATH.exists()
    entries = [line for line in WORDLIST_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(entries) >= 100
    assert "password" in entries


def test_builders_reject_untrusted_values(tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    with pytest.raises(ValueError):
        build_openssl_command(sample, "genrsa")
    with pytest.raises(ValueError):
        build_volatility_command(sample, "--help")
    with pytest.raises(ValueError):
        build_john_command(sample, "incremental", tmp_path / "pot")
    with pytest.raises(ValueError):
        build_hashcat_command(sample, "-a 3", tmp_path / "out")
    with pytest.raises(ValueError):
        build_sleuthkit_command(sample, "mount")
    with pytest.raises(ValueError):
        build_msf_search_command("smb; sessions -i 1")
    with pytest.raises(ValueError):
        build_msf_search_command("$(id)")


def test_builders_use_fixed_argument_profiles(tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")
    openssl_args = build_openssl_command(sample, "csr")
    assert openssl_args[:2] == ["openssl", "req"]
    assert "-in" in openssl_args and "-inform" in openssl_args
    assert openssl_args[openssl_args.index("-inform") + 1] == "DER"
    assert "-verify" in openssl_args and "-noout" in openssl_args

    volatility_args = build_volatility_command(sample, "windows.pslist")
    assert volatility_args == ["vol", "-f", str(sample), "windows.pslist"]
    assert set(VOLATILITY_PLUGINS) >= {"banners", "windows.pslist", "linux.pslist"}

    john_args = build_john_command(sample, "raw-md5", tmp_path / "john.pot")
    assert "--format=raw-md5" in john_args
    assert f"--wordlist={WORDLIST_PATH}" in john_args
    assert str(sample) == john_args[-1]

    hashcat_args = build_hashcat_command(sample, "sha256", tmp_path / "hashcat.out")
    assert hashcat_args[:6] == ["hashcat", "-m", "1400", "-a", "0", "--quiet"]
    assert hashcat_args[hashcat_args.index("--outfile-format") + 1] == "1,2"
    assert str(sample) in hashcat_args

    fls_args = build_sleuthkit_command(sample, "deleted")
    assert fls_args == ["fls", *AUTOPSY_OPERATIONS["deleted"], str(sample)]

    msf_args = build_msf_search_command("smb ms17_010")
    assert msf_args[-1] == "search smb ms17_010; exit"

    zap_args = build_zap_command("http://127.0.0.1/", tmp_path / "zap.json", 300)
    assert zap_args[0] == "zap-baseline.py"
    assert "-J" in zap_args and "-I" in zap_args
    assert zap_args[zap_args.index("-t") + 1] == "http://127.0.0.1/"


def test_parsers_handle_adapter_output() -> None:
    assert parse_msf_search("  0  exploit/windows/smb/ms17_010  x\n  1  auxiliary/scanner/smb")["module_count"] == 2
    volatility = parse_volatility_output("PID ImageFileName\n4 System\n9 mimikatz.exe", "windows.pslist")
    assert volatility["rows"] == 2
    assert volatility["suspicious_indicators"] == ["mimikatz"]
    fls = parse_fls_output("d/d 11: lost+found\nr/r * 13: /home/u/tool.exe\n")
    assert fls["entry_count"] == 2
    assert fls["entries"][1]["deleted"] is True
    recipe = validate_recipe([{"op": "To Base64"}, "MD5"])
    assert recipe == 2
    with pytest.raises(ValueError):
        validate_recipe([{"args": []}])
    with pytest.raises(ValueError):
        validate_recipe(["x"] * 21)


def test_openssl_dates_and_csr_verification() -> None:
    parsed = parse_openssl_output(
        "certificate",
        "Subject: CN=lab.local\nIssuer: CN=lab.local\n"
        "Not Before: Jan  1 00:00:00 2025 GMT\n"
        "Not After : Jan  1 00:00:00 2027 GMT\n"
        "Public-Key: (1024 bit)\nSignature Algorithm: sha1WithRSAEncryption\n"
        "DNS:lab.local, DNS:www.lab.local\n",
    )
    assert parsed["subject"] == "CN=lab.local"
    assert parsed["key_bits"] == 1024
    assert parsed["dns_names"] == ["lab.local", "www.lab.local"]
    assert parsed["not_after_utc"].startswith("2027-01-01")

    csr = parse_openssl_output("csr", "Certificate Request:\nverify OK\n")
    assert csr["signature_verified"] is True
    failed = parse_openssl_output("csr", "verify failure\n")
    assert failed["signature_verified"] is False


def test_pot_and_outfile_parsers_mask_values(tmp_path: Path) -> None:
    pot = tmp_path / "john.pot"
    pot.write_text("5f4dcc3b5aa765d61d8327deb882cf99:password\n", encoding="utf-8")
    recovered = parse_pot_file(pot)
    assert recovered[0]["hash"].startswith("5f4dcc3b5aa7")
    assert "password" not in recovered[0]["plaintext_preview"]
    assert recovered[0]["plaintext_preview"].startswith("p")

    outfile = tmp_path / "hashcat.out"
    outfile.write_text("5f4dcc3b5aa765d61d8327deb882cf99:password\n", encoding="utf-8")
    recovered = parse_hashcat_outfile(outfile)
    assert len(recovered) == 1
    assert "password" not in recovered[0]["plaintext_preview"]


def test_zap_report_parsing() -> None:
    alerts = parse_zap_report(
        {
            "site": [
                {
                    "alerts": [
                        {
                            "pluginid": "10021",
                            "alert": "X-Content-Type-Options Header Missing",
                            "riskcode": "1",
                            "confidence": "Medium",
                            "desc": "<p>Header missing</p>",
                            "solution": "<p>Set nosniff</p>",
                            "instances": [{"uri": "http://127.0.0.1/"}],
                        }
                    ]
                }
            ]
        }
    )
    assert alerts[0]["severity"] == "low"
    assert alerts[0]["description"] == "Header missing"
    assert alerts[0]["evidence"] == "http://127.0.0.1/"


def _make_certificate(tmp_path: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.local")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("lab.local")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "cert.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .sign(key, hashes.SHA256())
    )
    csr_path = tmp_path / "request.pem"
    csr_path.write_bytes(csr.public_bytes(serialization.Encoding.PEM))
    return cert_path, csr_path


@pytest.mark.asyncio
async def test_openssl_executor_uses_real_binary(tmp_path: Path) -> None:
    cert_path, csr_path = _make_certificate(tmp_path)
    ctx = ctx_for("openssl", {"operation": "certificate"}, tmp_path, cert_path)
    result = await EXECUTORS["openssl"](ctx)
    assert result.summary["subject"] == "CN=lab.local"
    assert "lab.local" in result.summary["dns_names"]
    assert result.findings == []

    ctx = ctx_for("openssl", {"operation": "csr"}, tmp_path, csr_path)
    result = await EXECUTORS["openssl"](ctx)
    assert result.summary["signature_verified"] is True


@pytest.mark.asyncio
async def test_metasploit_search_parses_modules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    fake_binary(
        tmp_path,
        "msfconsole",
        'echo "Matching Modules"\n'
        'echo "  0  exploit/windows/smb/ms17_010_eternalblue  2017-03-14  average"\n'
        'echo "  1  auxiliary/scanner/smb/smb_version"\n',
    )
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    ctx = ctx_for("metasploit", {"query": "smb"}, tmp_path)
    result = await EXECUTORS["metasploit"](ctx)
    assert result.summary["module_count"] == 2
    assert "exploit/windows/smb/ms17_010_eternalblue" in result.summary["modules"]


@pytest.mark.asyncio
async def test_volatility_executor_flags_suspicious_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    image = tmp_path / "memory.raw"
    image.write_bytes(b"\x00" * 1024)
    fake_binary(
        tmp_path,
        "vol",
        'echo "PID PPID ImageFileName"\n'
        'echo "4 0 System"\n'
        'echo "1234 4 mimikatz.exe"\n',
    )
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    ctx = ctx_for("volatility", {"plugin": "windows.pslist"}, tmp_path, image)
    result = await EXECUTORS["volatility"](ctx)
    assert result.summary["rows"] == 2
    assert result.findings[0]["severity"] == "high"
    assert "mimikatz" in result.findings[0]["title"].lower() or "mimikatz" in result.findings[0]["description"]


@pytest.mark.asyncio
async def test_john_executor_masks_recovered_values(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hashes = tmp_path / "hashes.txt"
    hashes.write_text("5f4dcc3b5aa765d61d8327deb882cf99\n", encoding="utf-8")
    fake_binary(
        tmp_path,
        "john",
        'pot=""\n'
        'for arg in "$@"; do case "$arg" in --pot=*) pot="${arg#--pot=}";; esac; done\n'
        'echo "5f4dcc3b5aa765d61d8327deb882cf99:s3cr3t-plain" > "$pot"\n'
        'echo "Loaded 1 password hash"\n',
    )
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    ctx = ctx_for("john", {"format": "raw-md5"}, tmp_path, hashes)
    result = await EXECUTORS["john"](ctx)
    assert result.summary["recovered_count"] == 1
    assert "s3cr3t-plain" not in json.dumps(result.summary)
    assert "s3cr3t-plain" not in ctx.output.text
    assert result.findings[0]["severity"] == "high"


@pytest.mark.asyncio
async def test_hashcat_executor_reads_outfile_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hashes = tmp_path / "hashes.txt"
    hashes.write_text("5f4dcc3b5aa765d61d8327deb882cf99\n", encoding="utf-8")
    fake_binary(
        tmp_path,
        "hashcat",
        'out=""\nprev=""\n'
        'for arg in "$@"; do if [ "$prev" = "--outfile" ]; then out="$arg"; fi; prev="$arg"; done\n'
        'echo "5f4dcc3b5aa765d61d8327deb882cf99:s3cr3t-plain" > "$out"\n',
    )
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    ctx = ctx_for("hashcat", {"mode": "md5"}, tmp_path, hashes)
    result = await EXECUTORS["hashcat"](ctx)
    assert result.summary["recovered_count"] == 1
    assert "s3cr3t-plain" not in json.dumps(result.summary)
    assert "s3cr3t-plain" not in ctx.output.text


@pytest.mark.asyncio
async def test_zap_executor_imports_report_findings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    report = {
        "site": [
            {
                "alerts": [
                    {
                        "pluginid": "10021",
                        "alert": "X-Content-Type-Options Header Missing",
                        "riskcode": "1",
                        "confidence": "Medium",
                        "desc": "<p>Header missing</p>",
                        "solution": "<p>Set nosniff</p>",
                        "instances": [{"uri": "http://127.0.0.1/"}],
                    }
                ]
            }
        ]
    }
    fake_binary(
        tmp_path,
        "zap-baseline.py",
        'report=""\nprev=""\n'
        'for arg in "$@"; do if [ "$prev" = "-J" ]; then report="$arg"; fi; prev="$arg"; done\n'
        f"cat > \"$report\" <<'JSON'\n{json.dumps(report)}\nJSON\n",
    )
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    ctx = ctx_for("zap-baseline", {"url": "http://127.0.0.1/"}, tmp_path)
    result = await EXECUTORS["zap"](ctx)
    assert result.summary["alert_count"] == 1
    assert result.findings[0]["severity"] == "low"
    assert result.findings[0]["title"] == "X-Content-Type-Options Header Missing"


@pytest.mark.asyncio
async def test_autopsy_executor_flags_deleted_executable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    image = tmp_path / "disk.img"
    image.write_bytes(b"\x00" * 1024)
    fake_binary(
        tmp_path,
        "fls",
        'echo "d/d 11: lost+found"\n'
        'echo "r/r 12: /home/user/notes.txt"\n'
        'echo "r/r * 13: /home/user/tool.exe"\n',
    )
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    ctx = ctx_for("autopsy", {"operation": "deleted"}, tmp_path, image)
    result = await EXECUTORS["autopsy"](ctx)
    assert result.summary["entry_count"] == 3
    assert result.summary["deleted_count"] == 1
    assert any("deleted" in item["title"].lower() for item in result.findings)


@pytest.mark.asyncio
async def test_cyberchef_posts_to_configured_service(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    received: dict = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            received.update(json.loads(self.rfile.read(length)))
            body = json.dumps({"value": "baked", "type": "string"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setattr(settings, "cyberchef_url", f"http://127.0.0.1:{server.server_port}")
        ctx = ctx_for("cyberchef", {"input": "hello", "recipe": '["To Base64"]'}, tmp_path)
        result = await EXECUTORS["cyberchef"](ctx)
    finally:
        server.shutdown()
        thread.join(timeout=5)
    assert received == {"input": "hello", "recipe": ["To Base64"]}
    assert result.summary["output"] == "baked"
    assert "baked" in ctx.output.text


@pytest.mark.asyncio
async def test_cyberchef_requires_configuration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "cyberchef_url", "")
    ctx = ctx_for("cyberchef", {"input": "hello", "recipe": '["To Base64"]'}, tmp_path)
    with pytest.raises(Exception) as exc:
        await EXECUTORS["cyberchef"](ctx)
    assert "not configured" in str(exc.value)


def test_registry_has_no_planned_entries_and_maps_executors() -> None:
    from app.tools.registry import TOOLS

    assert all(tool.runtime != "planned" for tool in TOOLS)
    for tool in TOOLS:
        if tool.supports_jobs and tool.runtime in {"native", "binary", "service"}:
            assert tool.executor in EXECUTORS
    for fmt in JOHN_FORMATS:
        assert fmt in {option.value for option in get_tool("john").params[1].options}
    for mode in HASHCAT_MODES:
        assert mode in {option.value for option in get_tool("hashcat").params[1].options}
