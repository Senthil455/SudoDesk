from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class EncodeRequest(BaseModel):
    operation: Literal[
        "base64_encode",
        "base64_decode",
        "url_encode",
        "url_decode",
        "hex_encode",
        "hex_decode",
        "html_encode",
        "html_decode",
    ]
    input: str = Field(max_length=200_000)


class EncodeResponse(BaseModel):
    operation: str
    output: str
    input_length: int
    output_length: int


class HashTextRequest(BaseModel):
    algorithm: Literal["md5", "sha1", "sha256", "sha512"]
    input: str = Field(max_length=1_000_000)


class HashResponse(BaseModel):
    algorithm: str
    digest: str
    input_length: int


class IdentifyHashRequest(BaseModel):
    hash: str = Field(min_length=8, max_length=512)


class HashCandidate(BaseModel):
    name: str
    confidence: str
    description: str


class IdentifyHashResponse(BaseModel):
    candidates: list[HashCandidate]


class PasswordStrengthRequest(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


class PasswordStrengthResponse(BaseModel):
    score: int
    label: str
    entropy_bits: float
    length: int
    checks: dict[str, bool]
    feedback: list[str]
    crack_time_estimate: str


class CertificateRequest(BaseModel):
    pem: str = Field(min_length=50, max_length=50_000)


class CertificateResponse(BaseModel):
    subject: dict[str, Any]
    issuer: dict[str, Any]
    serial_number: str
    not_before: str
    not_after: str
    days_remaining: int
    is_expired: bool
    signature_algorithm: str
    public_key_algorithm: str
    public_key_size: int | None
    san: list[str]
    fingerprint_sha256: str
    is_ca: bool
    version: int
