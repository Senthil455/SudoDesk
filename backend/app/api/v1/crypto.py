from __future__ import annotations

from fastapi import APIRouter

from app.api.deps import CurrentUser
from app.core.errors import ValidationAppError
from app.core.rate_limit import rate_limiter
from app.schemas.crypto import (
    CertificateRequest,
    CertificateResponse,
    EncodeRequest,
    EncodeResponse,
    HashResponse,
    HashTextRequest,
    IdentifyHashRequest,
    IdentifyHashResponse,
    PasswordStrengthRequest,
    PasswordStrengthResponse,
)
from app.services.crypto_service import (
    encode_operation,
    hash_text,
    identify,
    inspect_certificate,
    password_strength,
)

router = APIRouter(prefix="/crypto", tags=["Cryptography"])


@router.get("/algorithms")
async def algorithms(user: CurrentUser) -> dict:
    return {
        "operations": [
            {"id": "base64_encode", "name": "Base64 encode"},
            {"id": "base64_decode", "name": "Base64 decode"},
            {"id": "url_encode", "name": "URL encode"},
            {"id": "url_decode", "name": "URL decode"},
            {"id": "hex_encode", "name": "Hex encode"},
            {"id": "hex_decode", "name": "Hex decode"},
            {"id": "html_encode", "name": "HTML entity encode"},
            {"id": "html_decode", "name": "HTML entity decode"},
        ],
        "hashes": ["md5", "sha1", "sha256", "sha512"],
        "limits": {"input_chars": 200_000, "pem_chars": 50_000},
        "notice": "Operations run in memory and are not persisted. Hashing is not encryption.",
    }


@router.post("/encode", response_model=EncodeResponse)
async def encode(payload: EncodeRequest, user: CurrentUser) -> EncodeResponse:
    await rate_limiter.check(f"crypto:{user.id}", limit=120, window_seconds=60)
    output = encode_operation(payload.operation, payload.input)
    if len(output) > 400_000:
        raise ValidationAppError("Output is too large for a single operation")
    return EncodeResponse(
        operation=payload.operation,
        output=output,
        input_length=len(payload.input),
        output_length=len(output),
    )


@router.post("/hash", response_model=HashResponse)
async def hash_value(payload: HashTextRequest, user: CurrentUser) -> HashResponse:
    await rate_limiter.check(f"crypto:{user.id}", limit=120, window_seconds=60)
    digest = hash_text(payload.algorithm, payload.input)
    return HashResponse(algorithm=payload.algorithm, digest=digest, input_length=len(payload.input))


@router.post("/identify-hash", response_model=IdentifyHashResponse)
async def identify_hash(payload: IdentifyHashRequest, user: CurrentUser) -> IdentifyHashResponse:
    await rate_limiter.check(f"crypto:{user.id}", limit=120, window_seconds=60)
    return IdentifyHashResponse(candidates=identify(payload.hash))


@router.post("/password-strength", response_model=PasswordStrengthResponse)
async def analyze_password(payload: PasswordStrengthRequest, user: CurrentUser) -> PasswordStrengthResponse:
    await rate_limiter.check(f"password-strength:{user.id}", limit=60, window_seconds=60)
    # Deliberately no persistence, no logging, and no inclusion in audit metadata.
    return PasswordStrengthResponse(**password_strength(payload.password))


@router.post("/certificate", response_model=CertificateResponse)
async def certificate(payload: CertificateRequest, user: CurrentUser) -> CertificateResponse:
    await rate_limiter.check(f"crypto:{user.id}", limit=60, window_seconds=60)
    return CertificateResponse(**inspect_certificate(payload.pem))
