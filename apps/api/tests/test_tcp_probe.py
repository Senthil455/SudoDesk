from __future__ import annotations

import asyncio
import socket

import pytest

from app.execution.context import ExecutionContext
from app.execution.native.commands import expand_ports
from app.execution.native.network import tcp_probe
from app.tools.registry import get_tool


def test_expand_ports_accepts_ranges_and_deduplicates() -> None:
    assert expand_ports("22,80,443") == [22, 80, 443]
    assert expand_ports("8000-8003,80,8002") == [8000, 8001, 8002, 8003, 80]


@pytest.mark.parametrize("spec", ["0", "65536", "90-80", "80,,443", "22,80-", "", "1-2-3"])
def test_expand_ports_rejects_invalid_input(spec: str) -> None:
    with pytest.raises(ValueError):
        expand_ports(spec)


def test_expand_ports_enforces_the_port_budget() -> None:
    with pytest.raises(ValueError):
        expand_ports("1-1000")
    with pytest.raises(ValueError):
        expand_ports(",".join(str(port) for port in range(1, 202)))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_tcp_probe_reports_open_and_closed_ports(tmp_path) -> None:
    async def scenario() -> None:
        async def banner_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writer.write(b"SMOKE-BANNER\r\n")
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(banner_handler, "127.0.0.1", 0)
        open_port = int(server.sockets[0].getsockname()[1])
        closed_port = _free_port()
        tool = get_tool("netcat")
        assert tool is not None
        ctx = ExecutionContext(
            job_id="tcp-probe-test",
            tool=tool,
            params={
                "target": "127.0.0.1",
                "ports": f"{open_port},{closed_port}",
                "timeout_seconds": 1,
                "banner": "true",
            },
            target="127.0.0.1",
            user_id="test-user",
            workdir=tmp_path,
        )
        try:
            result = await tcp_probe(ctx)
        finally:
            server.close()
            await server.wait_closed()

        results = {item["port"]: item for item in result.summary["results"]}
        assert results[open_port]["state"] == "open"
        assert results[closed_port]["state"] == "closed"
        assert result.summary["open_ports"] == [open_port]
        assert "SMOKE-BANNER" in ctx.output.text

    asyncio.run(scenario())
