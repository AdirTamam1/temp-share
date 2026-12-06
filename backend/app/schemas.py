"""Pydantic request and response schemas for Ephemeral Secure Share."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

AuthMode = Literal["split_code", "passphrase"]


class CreateShareRequest(BaseModel):
    """Client-encrypted payload submitted to create a new ephemeral share."""

    ciphertext: str = Field(min_length=4, max_length=65536)
    iv: str = Field(min_length=8, max_length=64)
    salt: str = Field(min_length=8, max_length=64)
    auth_mode: AuthMode = "split_code"
    burn_after_read: bool = True
    ttl_minutes: Literal[15] = 15


class CreateShareResponse(BaseModel):
    """Metadata returned to the sender after creating a share."""

    code: str
    expires_at: datetime
    burn_after_read: bool


class RevealShareResponse(BaseModel):
    """Encrypted payload returned to the recipient for local browser decryption."""

    ciphertext: str
    iv: str
    salt: str
    auth_mode: AuthMode
    burn_after_read: bool
    burned: bool
    expires_at: datetime


class HealthResponse(BaseModel):
    """Health check response."""

    status: Literal["ok", "degraded"]
    database: Literal["connected", "unavailable"]
