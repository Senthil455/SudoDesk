from __future__ import annotations

import asyncio
import os
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

from app.core.config import settings
from app.tools.registry import ToolDefinition

ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Only these worker variables are copied into tool subprocesses. The rest of
# the worker environment (database URLs, secrets, broker credentials, proxy
# settings, etc.) must never be visible to external command-line tools.
CHILD_ENV_ALLOWLIST = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
)


class ToolExecutionError(Exception):
    """An error that is safe to report to the job owner."""


class ToolCancelled(Exception):
    pass


class ToolTimeout(ToolExecutionError):
    pass


def child_environment(workdir: Path, overrides: dict[str, str] | None = None) -> dict[str, str]:
    """Build a minimal, sanitized environment for an external tool process."""
    env = {key: value for key in CHILD_ENV_ALLOWLIST if (value := os.environ.get(key))}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env["HOME"] = str(workdir)
    env["TMPDIR"] = os.environ.get("TMPDIR") or "/tmp"
    env.setdefault("LANG", "C.UTF-8")
    if overrides:
        for key, value in overrides.items():
            if (
                not isinstance(key, str)
                or not isinstance(value, str)
                or not key
                or "\x00" in key
                or "\x00" in value
            ):
                raise ToolExecutionError("Invalid environment override")
            env[key] = value
    return env


def sanitize_text(value: str) -> str:
    value = ANSI_RE.sub("", value)
    value = CTRL_RE.sub("", value)
    return value.replace("\r\n", "\n").replace("\r", "\n")


class OutputBuffer:
    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max_bytes
        self._chunks: list[str] = []
        self._size = 0
        self.truncated = False

    def add(self, text: str) -> None:
        clean = sanitize_text(text)
        if not clean:
            return
        encoded_len = len(clean.encode("utf-8", errors="replace"))
        if self._size + encoded_len > self.max_bytes:
            remaining = max(0, self.max_bytes - self._size)
            if remaining:
                self._chunks.append(clean.encode("utf-8")[:remaining].decode("utf-8", errors="ignore"))
                self._size += remaining
            self.truncated = True
            return
        self._chunks.append(clean)
        self._size += encoded_len

    @property
    def text(self) -> str:
        suffix = "\n\n[Output truncated by SudoDesk output limit]" if self.truncated else ""
        return "".join(self._chunks) + suffix


LogCallback = Callable[[str, str], Awaitable[None]]
CancelCheck = Callable[[], Awaitable[bool]]


@dataclass
class ExecutionContext:
    job_id: str
    tool: ToolDefinition
    params: dict[str, Any]
    target: str | None
    user_id: str
    workdir: Path
    file_path: Path | None = None
    extra_authorized_targets: list[str] = field(default_factory=list)
    timeout_seconds: int = 300
    log_callback: LogCallback | None = None
    cancel_check: CancelCheck | None = None
    output: OutputBuffer = field(init=False)

    def __post_init__(self) -> None:
        self.output = OutputBuffer(settings.max_job_output_kb * 1024)

    async def log(self, level: str, message: str) -> None:
        self.output.add(f"[{level}] {message}\n")
        if self.log_callback:
            await self.log_callback(level, message[:2000])

    async def cancelled(self) -> bool:
        if self.cancel_check is None:
            return False
        return await self.cancel_check()

    async def run_command(
        self,
        args: list[str],
        *,
        timeout: int | None = None,
        env: dict[str, str] | None = None,
        max_lines_logged: int = 40,
    ) -> str:
        """Run an allowlisted argv array — never a shell string."""
        if not args or any(not isinstance(a, str) or "\x00" in a for a in args):
            raise ToolExecutionError("Invalid command arguments")
        binary = shutil.which(args[0])
        if not binary:
            raise ToolExecutionError(f"The executable '{args[0]}' is not installed in the execution worker")
        resolved = [binary, *args[1:]]
        await self.log("info", f"Starting {Path(binary).name} with the allowlisted command profile")
        started = asyncio.get_running_loop().time()
        process = await asyncio.create_subprocess_exec(
            *resolved,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            cwd=str(self.workdir),
            env=child_environment(self.workdir, env),
            limit=1024 * 1024,
        )
        process_output = OutputBuffer(settings.max_job_output_kb * 1024)
        lines = 0

        async def pump() -> None:
            nonlocal lines
            assert process.stdout is not None
            while True:
                try:
                    line = await process.stdout.readline()
                except ValueError:
                    break
                if not line:
                    break
                text = sanitize_text(line.decode("utf-8", errors="replace"))
                process_output.add(text)
                self.output.add(text)
                if self.log_callback and lines < max_lines_logged and text.strip():
                    await self.log_callback("debug", text.strip()[:500])
                lines += 1

        pump_task = asyncio.create_task(pump())
        deadline = started + (timeout or self.timeout_seconds)
        try:
            while process.returncode is None:
                if await self.cancelled():
                    process.kill()
                    await process.wait()
                    raise ToolCancelled()
                if asyncio.get_running_loop().time() > deadline:
                    process.kill()
                    await process.wait()
                    raise ToolTimeout("The tool exceeded its execution time limit")
                await asyncio.sleep(0.25)
            await pump_task
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()
            if not pump_task.done():
                pump_task.cancel()
                await asyncio.gather(pump_task, return_exceptions=True)
        await self.log("info", f"Process exited with code {process.returncode}")
        return process_output.text


@dataclass
class ToolResult:
    summary: dict[str, Any] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


def finding(
    title: str,
    severity: str,
    description: str,
    recommendation: str,
    evidence: str | None = None,
) -> dict[str, Any]:
    return {
        "id": None,
        "title": title,
        "severity": severity,
        "description": description,
        "recommendation": recommendation,
        "evidence": evidence,
    }
