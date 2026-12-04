from __future__ import annotations

import shlex
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

MAX_READ_BYTES = 64 * 1024
EMULATOR_STARTED_AT = datetime.now(timezone.utc)


@dataclass
class ShellState:
    root: Path
    cwd: str = "/home/sandbox"
    history: list[str] = field(default_factory=list)

    def actual_path(self, target: str | None) -> Path:
        """Resolve a virtual path to a sandboxed real path without changing cwd."""
        if not target or target == ".":
            virtual = self.cwd
        elif target.startswith("/"):
            virtual = target
        else:
            base = self.cwd.rstrip("/")
            virtual = f"{base}/{target}"
        home = "/home/sandbox"
        if not (virtual == home or virtual.startswith(home + "/")):
            raise ValueError("Path is outside the sandbox home directory")
        relative = virtual[len(home) :].lstrip("/")
        candidate = (self.root / relative).resolve()
        if not candidate.is_relative_to(self.root.resolve()):
            raise ValueError("Path is outside the sandbox home directory")
        return candidate

    def change_directory(self, target: str) -> Path:
        candidate = self.actual_path(target)
        if not candidate.is_dir():
            raise NotADirectoryError(target)
        home = "/home/sandbox"
        relative = candidate.relative_to(self.root.resolve()).as_posix()
        self.cwd = home + (f"/{relative}" if relative not in {"", "."} else "")
        return candidate

    @property
    def relative_path(self) -> str:
        if self.cwd == "/home/sandbox":
            return "~"
        return "~" + self.cwd[len("/home/sandbox") :]


def prompt_for(state: ShellState) -> str:
    return f"\x1b[38;5;42msandbox@sudodesk\x1b[0m:\x1b[38;5;45m{state.relative_path}\x1b[0m$ "


def banner(mode: str) -> str:
    if mode == "gateway":
        return (
            "\x1b[38;5;42mSudoDesk Terminal\x1b[0m — isolated Linux PTY\r\n"
            "This shell is confined to the terminal gateway container. Host access is unavailable.\r\n\r\n"
        )
    return (
        "\x1b[38;5;42mSudoDesk Terminal\x1b[0m — development sandbox\r\n"
        "Running a restricted command emulator because the Linux PTY gateway is not configured.\r\n"
        "Type \x1b[1mhelp\x1b[0m for supported commands. No host shell access is available.\r\n\r\n"
    )


def _listing(path: Path, show_all: bool, long_format: bool) -> str:
    if not path.exists():
        raise ValueError("No such file or directory")
    if path.is_file():
        return f"{path.name}\r\n"
    entries = sorted(path.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
    if not show_all:
        entries = [entry for entry in entries if not entry.name.startswith(".")]
    if not entries:
        return ""
    if long_format:
        lines = []
        for entry in entries:
            kind = "d" if entry.is_dir() else "-"
            size = entry.stat().st_size if entry.is_file() else 4096
            lines.append(f"{kind}rw-r--r--  1 sandbox sandbox {size:>8}  {entry.name}{'/' if entry.is_dir() else ''}")
        return "\r\n".join(lines) + "\r\n"
    return "  ".join(f"{entry.name}{'/' if entry.is_dir() else ''}" for entry in entries) + "\r\n"


async def execute_command(command: str, state: ShellState) -> tuple[str, bool]:
    """Execute an allowlisted emulated shell command. Returns (output, should_exit)."""
    line = command.strip()
    if not line:
        return "", False
    state.history.append(line)
    try:
        parts = shlex.split(line)
    except ValueError as exc:
        return f"bash: syntax error: {exc}\r\n", False
    if not parts:
        return "", False
    command_name = parts[0]
    args = parts[1:]

    if command_name in {"exit", "logout"}:
        return "Connection to sandbox closed.\r\n", True
    if command_name == "help":
        return (
            "SudoDesk development sandbox commands\r\n"
            "  ls [-la] [path]   list sandbox files\r\n"
            "  pwd               print working directory\r\n"
            "  cd <path>         change directory (confined to /home/sandbox)\r\n"
            "  cat/head/tail <f> read a sandbox file\r\n"
            "  touch/mkdir <p>   create a sandbox file or directory\r\n"
            "  rm <p>            remove a sandbox file or directory\r\n"
            "  grep <pat> <file> search a sandbox file\r\n"
            "  echo <text>       print text\r\n"
            "  whoami/id/env     sandbox identity context\r\n"
            "  uname/date/uptime system information\r\n"
            "  history           command history for this session\r\n"
            "  clear             clear the screen\r\n"
            "  exit              close the session\r\n"
            "Network and system administration commands run through dedicated tool workspaces,\r\n"
            "not this shell. The production terminal gateway provides a real restricted Linux PTY.\r\n",
            False,
        )
    if command_name == "clear":
        return "\x1b[2J\x1b[H", False
    if command_name == "pwd":
        return state.cwd + "\r\n", False
    if command_name == "whoami":
        return "sandbox\r\n", False
    if command_name == "id":
        return "uid=1000(sandbox) gid=1000(sandbox) groups=1000(sandbox)\r\n", False
    if command_name == "uname":
        if "-a" in args:
            return "SudoDesk-emulator 1.0 restricted-browser-terminal (no host kernel access)\r\n", False
        return "SudoDesk-emulator\r\n", False
    if command_name == "date":
        from datetime import datetime, timezone

        return datetime.now(timezone.utc).strftime("%a %b %d %H:%M:%S UTC %Y") + "\r\n", False
    if command_name == "uptime":
        from datetime import datetime, timedelta, timezone

        # Truthful process uptime for the API/terminal emulator, not a fictitious host.
        uptime = datetime.now(timezone.utc) - EMULATOR_STARTED_AT
        total_seconds = int(uptime.total_seconds())
        days, rem = divmod(total_seconds, 86400)
        hours, rem = divmod(rem, 3600)
        minutes, seconds = divmod(rem, 60)
        return (
            f" SudoDesk emulator uptime: {days}d {hours:02d}:{minutes:02d}:{seconds:02d}; "
            "no host shell is available\r\n"
        ), False
    if command_name == "env":
        return (
            "USER=sandbox\r\nHOME=/home/sandbox\r\nSHELL=/bin/rbash\r\n"
            "PATH=/usr/local/bin:/usr/bin:/bin\r\nSUDODESK_SANDBOX=1\r\nSUDODESK_EMULATOR=1\r\n"
        ), False
    if command_name == "history":
        if not state.history:
            return ""
        return "".join(f"{i:>4}  {item}\r\n" for i, item in enumerate(state.history, start=1)), False
    if command_name == "echo":
        text = line[len("echo") :].strip()
        if text[:1] in {"'", '"'} and text[-1:] == text[:1]:
            text = text[1:-1]
        return text + "\r\n", False
    if command_name == "ls":
        show_all = any(arg.startswith("-") and "a" in arg for arg in args)
        long_format = any(arg.startswith("-") and "l" in arg for arg in args)
        paths = [arg for arg in args if not arg.startswith("-")]
        try:
            path = state.actual_path(paths[0] if paths else None)
            return _listing(path, show_all, long_format), False
        except ValueError as exc:
            return f"ls: {exc}\r\n", False
    if command_name == "cd":
        if len(args) != 1:
            return "cd: expected one argument\r\n", False
        try:
            state.change_directory(args[0])
        except NotADirectoryError:
            return "cd: not a directory\r\n", False
        except ValueError as exc:
            return f"cd: {exc}\r\n", False
        return "", False
    if command_name in {"cat", "head", "tail"}:
        if len(args) != 1:
            return f"{command_name}: expected one file\r\n", False
        try:
            path = state.actual_path(args[0])
        except ValueError as exc:
            return f"{command_name}: {exc}\r\n", False
        if not path.is_file():
            return f"{command_name}: no such file\r\n", False
        data = path.read_bytes()[:MAX_READ_BYTES]
        text = data.decode("utf-8", errors="replace").replace("\n", "\r\n")
        if command_name == "head":
            text = "\r\n".join(text.split("\r\n")[:10]) + "\r\n"
        elif command_name == "tail":
            text = "\r\n".join(text.split("\r\n")[-10:]) + "\r\n"
        return text, False
    if command_name == "wc":
        if not args:
            return "wc: expected a file\r\n", False
        try:
            path = state.actual_path(args[-1])
        except ValueError as exc:
            return f"wc: {exc}\r\n", False
        if not path.is_file():
            return "wc: no such file\r\n", False
        data = path.read_bytes()
        return f"{len(data.splitlines())} {len(data.split())} {len(data)} {path.name}\r\n", False
    if command_name == "grep":
        if len(args) < 2:
            return "grep: usage: grep <pattern> <file>\r\n", False
        try:
            path = state.actual_path(args[-1])
        except ValueError as exc:
            return f"grep: {exc}\r\n", False
        if not path.is_file():
            return "grep: no such file\r\n", False
        pattern = args[0]
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return "grep: cannot read file\r\n", False
        matches = [line for line in text.splitlines() if pattern in line]
        return "".join(f"{line}\r\n" for line in matches[:200]) or "", False
    if command_name == "touch":
        if not args:
            return "touch: missing file operand\r\n", False
        try:
            path = state.actual_path(args[0])
            if not path.parent.exists():
                return "touch: parent directory does not exist\r\n", False
            path.touch(exist_ok=True)
            return "", False
        except ValueError as exc:
            return f"touch: {exc}\r\n", False
    if command_name == "mkdir":
        if not args:
            return "mkdir: missing operand\r\n", False
        try:
            path = state.actual_path(args[0])
            path.mkdir(parents=False, exist_ok=False)
            return "", False
        except FileExistsError:
            return "mkdir: file exists\r\n", False
        except (ValueError, OSError) as exc:
            return f"mkdir: {exc}\r\n", False
    if command_name == "rm":
        targets = [arg for arg in args if not arg.startswith("-")]
        if not targets:
            return "rm: missing operand\r\n", False
        try:
            path = state.actual_path(targets[0])
            if path == state.root.resolve():
                return "rm: refusing to remove the sandbox home directory\r\n", False
            if path.is_dir():
                if any(arg.startswith("-") and "r" in arg for arg in args):
                    import shutil

                    shutil.rmtree(path)
                else:
                    return "rm: is a directory\r\n", False
            else:
                path.unlink()
            return "", False
        except FileNotFoundError:
            return "rm: no such file or directory\r\n", False
        except ValueError as exc:
            return f"rm: {exc}\r\n", False
    if command_name == "sudo":
        return "sandbox is not in the sudoers file. This incident has been logged.\r\n", False
    return f"bash: {command_name}: command not found\r\n", False


def initialize_shell(root: Path) -> ShellState:
    root.mkdir(parents=True, exist_ok=True)
    readme = root / "README.txt"
    if not readme.exists():
        readme.write_text(
            "SudoDesk terminal sandbox\n\n"
            "This directory is isolated from the host and from other users.\n"
            "Run `help` to list available commands in the development emulator.\n"
            "Network assessment tools live in the SudoDesk tool workspaces.\n",
            encoding="utf-8",
        )
    return ShellState(root=root)
