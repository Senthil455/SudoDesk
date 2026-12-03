from __future__ import annotations

from enum import StrEnum


class Role(StrEnum):
    ADMIN = "admin"
    USER = "user"


class JobStatus(StrEnum):
    QUEUED = "queued"
    INITIALIZING = "initializing"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


TERMINAL_JOB_STATUSES = {JobStatus.COMPLETED, JobStatus.FAILED, JobStatus.CANCELLED}
ACTIVE_JOB_STATUSES = {JobStatus.QUEUED, JobStatus.INITIALIZING, JobStatus.RUNNING}


class ToolRuntime(StrEnum):
    NATIVE = "native"
    BINARY = "binary"
    PLANNED = "planned"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class TerminalStatus(StrEnum):
    ACTIVE = "active"
    CLOSED = "closed"
    EXPIRED = "expired"


class ReportFormat(StrEnum):
    PDF = "pdf"
    JSON = "json"
    CSV = "csv"
    HTML = "html"


CATEGORY_SEED = [
    {
        "slug": "network-security",
        "name": "Network Security",
        "description": "Host discovery, port scanning, DNS and routing intelligence for authorized networks.",
        "icon": "network",
        "sort_order": 1,
    },
    {
        "slug": "web-security",
        "name": "Web Security",
        "description": "Inspect HTTP responses, security headers, TLS configuration and web server posture.",
        "icon": "globe",
        "sort_order": 2,
    },
    {
        "slug": "vulnerability-assessment",
        "name": "Vulnerability Assessment",
        "description": "Template-driven checks, exploit intelligence lookups and finding management.",
        "icon": "scan-search",
        "sort_order": 3,
    },
    {
        "slug": "penetration-testing",
        "name": "Penetration Testing",
        "description": "Controlled lab tooling and documentation for authorized adversary simulation.",
        "icon": "crosshair",
        "sort_order": 4,
    },
    {
        "slug": "digital-forensics",
        "name": "Digital Forensics",
        "description": "File metadata, binary analysis and memory artefact examination in isolated storage.",
        "icon": "fingerprint",
        "sort_order": 5,
    },
    {
        "slug": "password-security",
        "name": "Password Security",
        "description": "Hash identification, password strength analysis and offline audit workflows.",
        "icon": "key-round",
        "sort_order": 6,
    },
    {
        "slug": "cryptography",
        "name": "Cryptography",
        "description": "Encoding, hashing, certificate inspection and everyday cryptographic operations.",
        "icon": "binary",
        "sort_order": 7,
    },
    {
        "slug": "file-analysis",
        "name": "File Analysis",
        "description": "Identify, hash and inspect files submitted to the isolated analysis pipeline.",
        "icon": "file-search",
        "sort_order": 8,
    },
]

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
