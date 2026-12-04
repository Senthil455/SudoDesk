from __future__ import annotations

import json

import pytest

from app.execution.native.vuln import (
    build_nuclei_command,
    build_searchsploit_command,
    parse_nuclei_output,
)


def test_nuclei_command_is_fixed_and_non_interactive() -> None:
    args = build_nuclei_command("http://lab.local", "exposures")
    assert args[0] == "nuclei"
    assert args[args.index("-u") + 1] == "http://lab.local"
    assert "-jsonl" in args
    assert "-no-interactsh" in args
    assert "-disable-update-check" in args
    assert "-headless" not in args
    assert "-fuzz" not in args
    assert args[args.index("-tags") + 1] == "exposure"


def test_nuclei_rejects_unknown_profiles() -> None:
    with pytest.raises(ValueError):
        build_nuclei_command("http://lab.local", "everything")


@pytest.mark.parametrize(
    "query",
    ["-u", "--update", "a; rm -rf /", "`id`", "x" * 101, ""],
)
def test_searchsploit_rejects_option_injection(query: str) -> None:
    with pytest.raises(ValueError):
        build_searchsploit_command(query)


def test_searchsploit_accepts_plain_metadata_query() -> None:
    assert build_searchsploit_command("Apache 2.4.49") == ["searchsploit", "Apache 2.4.49"]


def test_nuclei_parser_handles_matches_and_malformed_lines() -> None:
    payload = {
        "template-id": "exposed-panel",
        "info": {
            "name": "Exposed administration panel",
            "severity": "medium",
            "description": "An administrative interface is reachable.",
            "remediation": "Restrict the panel to trusted networks.",
        },
        "matched-at": "http://lab.local/admin",
    }
    text = "\n".join(
        [
            "[INF] scanned 1 host",
            json.dumps(payload),
            "{not valid json",
            json.dumps({"template-id": "tech-detect", "info": {"name": "Tech", "severity": "info"}}),
        ]
    )
    findings, matches = parse_nuclei_output(text)
    assert len(findings) == 2
    assert findings[0]["title"] == "Exposed administration panel"
    assert findings[0]["severity"] == "medium"
    assert findings[0]["evidence"] == "exposed-panel @ http://lab.local/admin"
    assert findings[1]["severity"] == "info"
    assert matches[0]["matched_at"] == "http://lab.local/admin"
