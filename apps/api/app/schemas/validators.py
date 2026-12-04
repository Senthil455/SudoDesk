from __future__ import annotations

import re
from typing import Annotated

from email_validator import EmailNotValidError, validate_email
from pydantic import AfterValidator

# RFC 6761/6762 reserve these names for local use. Self-hosted SudoDesk
# deployments commonly use addresses such as admin@sudodesk.local, and the
# bootstrap dotenv example does too, so they must be usable consistently by
# registration, login, the CLI and the bootstrap administrator.
_SPECIAL_USE_DOMAINS = ("localhost", "local", "test", "internal", "lan", "home.arpa")
_SPECIAL_DOMAIN_RE = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")
_LOCAL_PART_RE = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}")


def normalize_email(value: str) -> str:
    """Validate and lowercase an email address.

    Standard addresses are validated with ``email-validator`` (deliverability
    is never checked here). Addresses on reserved special-use domains are
    accepted when their local part and domain are syntactically sound, so local
    lab administrators can sign in with the addresses they create.
    """

    if not isinstance(value, str):
        raise ValueError("Enter a valid email address")
    text = value.strip()
    if not text or len(text) > 320:
        raise ValueError("Enter a valid email address")

    try:
        return validate_email(text, check_deliverability=False, test_environment=True).normalized.lower()
    except EmailNotValidError:
        pass

    local, separator, domain = text.rpartition("@")
    domain = domain.strip().rstrip(".").lower()
    if not separator or not _LOCAL_PART_RE.fullmatch(local):
        raise ValueError("Enter a valid email address")
    special = domain in _SPECIAL_USE_DOMAINS or any(
        domain.endswith(f".{suffix}") for suffix in _SPECIAL_USE_DOMAINS
    )
    if not special or not _SPECIAL_DOMAIN_RE.fullmatch(domain):
        raise ValueError("Enter a valid email address")
    return f"{local.lower()}@{domain}"


EmailAddress = Annotated[str, AfterValidator(normalize_email)]
