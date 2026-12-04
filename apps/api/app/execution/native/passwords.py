from __future__ import annotations

from collections import Counter
from pathlib import Path
from statistics import median
from typing import Any

from app.execution.context import ExecutionContext, ToolExecutionError, ToolResult, finding

# Small, curated sample used only to flag obvious weak choices in an uploaded
# wordlist. This is not a cracking dictionary and no password is ever hashed or
# tested against an authentication system.
COMMON_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234",
    "111111", "1234567", "dragon", "123123", "baseball", "abc123", "football",
    "monkey", "letmein", "shadow", "master", "666666", "qwertyuiop", "123321",
    "mustang", "1234567890", "michael", "654321", "superman", "1qaz2wsx",
    "7777777", "121212", "000000", "qazwsx", "123qwe", "killer", "trustno1",
    "jordan", "jennifer", "zxcvbnm", "asdfgh", "hunter", "buster", "soccer",
    "harley", "batman", "andrew", "tigger", "sunshine", "iloveyou", "charlie",
    "robert", "thomas", "hockey", "ranger", "daniel", "starwars", "klaster",
    "112233", "george", "computer", "michelle", "jessica", "pepper", "1111",
    "zxcbnm", "555555", "11111111", "131313", "freedom", "777777", "pass",
    "maggie", "159753", "aaaaaa", "ginger", "princess", "joshua", "cheese",
    "amanda", "summer", "love", "ashley", "nicole", "chelsea", "biteme",
    "matthew", "access", "yankees", "987654321", "dallas", "austin", "thunder",
    "taylor", "matrix", "admin", "welcome", "secret", "letmein1", "changeme",
}

def _mask(value: str) -> str:
    if len(value) <= 2:
        return "*" * len(value)
    return value[0] + "*" * max(1, min(10, len(value) - 2)) + value[-1]


def _read_wordlist(path: Path | None) -> list[str]:
    if path is None or not path.exists():
        raise ToolExecutionError("The uploaded file is no longer available")
    size = path.stat().st_size
    if size > 10 * 1024 * 1024:
        raise ToolExecutionError("The wordlist exceeds the 10 MB analysis limit")
    data = path.read_bytes()
    text = data.decode("utf-8", errors="replace")
    entries: list[str] = []
    for line in text.splitlines():
        if len(entries) >= 200_000:
            break
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        entries.append(value[:256])
    return entries


def analyze_password_list(entries: list[str]) -> dict[str, Any]:
    if not entries:
        raise ToolExecutionError("No password entries were found in the file")
    counts = Counter(entries)
    lengths = [len(value) for value in entries]
    duplicates = sum(count - 1 for count in counts.values() if count > 1)
    common_hits = [value for value in entries if value.lower() in COMMON_PASSWORDS]
    all_digits = sum(1 for value in entries if value.isdigit())
    all_alpha = sum(1 for value in entries if value.isalpha())
    short = [value for value in entries if len(value) < 8]
    long_enough = sum(1 for value in entries if len(value) >= 12)
    masked_examples = [_mask(value) for value, _ in counts.most_common(5)]
    return {
        "entries": len(entries),
        "unique": len(counts),
        "duplicates": duplicates,
        "duplicate_ratio": round(duplicates / len(entries), 3),
        "length": {
            "min": min(lengths),
            "median": median(lengths),
            "max": max(lengths),
            "mean": round(sum(lengths) / len(lengths), 1),
        },
        "short_count": len(short),
        "short_ratio": round(len(short) / len(entries), 3),
        "long_enough_ratio": round(long_enough / len(entries), 3),
        "all_digits": all_digits,
        "all_alpha": all_alpha,
        "common_count": len(common_hits),
        "common_ratio": round(len(common_hits) / len(entries), 3),
        "masked_examples": masked_examples,
    }


async def password_list_audit(ctx: ExecutionContext) -> ToolResult:
    entries = _read_wordlist(ctx.file_path)
    stats = analyze_password_list(entries)
    findings: list[dict] = []
    if stats["common_count"]:
        findings.append(
            finding(
                "Common passwords present in the list",
                "high",
                f"{stats['common_count']} entr(y/ies) match a well-known default or breached password.",
                "Force a reset for accounts using these values and block common passwords at registration.",
            )
        )
    if stats["short_ratio"] >= 0.2:
        findings.append(
            finding(
                "Many passwords are shorter than eight characters",
                "medium",
                f"{stats['short_count']} of {stats['entries']} entries ({stats['short_ratio'] * 100:.0f}%) are shorter than eight characters.",
                "Enforce a minimum length of at least 12 characters and screen against breached-password lists.",
            )
        )
    if stats["duplicate_ratio"] >= 0.3:
        findings.append(
            finding(
                "High duplication in the password list",
                "medium",
                f"{stats['duplicates']} duplicate entries were found ({stats['duplicate_ratio'] * 100:.0f}%).",
                "Duplicates indicate shared passwords; enforce unique credentials per account.",
            )
        )
    if stats["all_digits"] >= max(10, stats["entries"] * 0.2):
        findings.append(
            finding(
                "Numeric-only passwords are common",
                "low",
                f"{stats['all_digits']} entries contain only digits.",
                "Require a mix of character classes or, preferably, long passphrases.",
            )
        )
    lines = [
        "Password list audit (offline, values masked)",
        f"Entries: {stats['entries']} ({stats['unique']} unique)",
        f"Duplicates: {stats['duplicates']} ({stats['duplicate_ratio'] * 100:.1f}%)",
        f"Length: min {stats['length']['min']}, median {stats['length']['median']}, mean {stats['length']['mean']}, max {stats['length']['max']}",
        f"Shorter than 8: {stats['short_count']} ({stats['short_ratio'] * 100:.1f}%)",
        f"At least 12 characters: {stats['long_enough_ratio'] * 100:.1f}%",
        f"Common password matches: {stats['common_count']} ({stats['common_ratio'] * 100:.1f}%)",
        f"Digits only: {stats['all_digits']}; letters only: {stats['all_alpha']}",
        "",
        "Most frequent values (masked): " + ", ".join(stats["masked_examples"]),
        "",
        "The uploaded list is analysed in memory only. No hashing, cracking or authentication attempt is performed.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={**stats, "bytes_analyzed": sum(len(value) for value in entries)},
        findings=findings,
        metadata={"values_masked": True},
    )
