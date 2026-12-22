from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    jwt_secret: str
    database: str = ":memory:"
    demo_data: bool = False
    token_minutes: int = 15
    transfer_limit_cents: int = 1_000_000

    @classmethod
    def from_env(cls) -> Settings:
        secret = os.environ.get("BANK_JWT_SECRET", "")
        if len(secret) < 32:
            raise RuntimeError("BANK_JWT_SECRET must be set to at least 32 characters")
        return cls(
            jwt_secret=secret,
            database=os.environ.get("BANK_DATABASE", ":memory:"),
            demo_data=os.environ.get("BANK_DEMO_DATA", "false").lower() == "true",
        )
