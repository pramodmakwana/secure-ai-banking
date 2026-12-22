"""Entry point: python -m bank"""

from __future__ import annotations

import os

import uvicorn

from .config import Settings
from .main import create_app, seed_demo
from .store import Store


def main() -> None:
    settings = Settings.from_env()
    store = Store(settings.database)
    if settings.demo_data:
        seed_demo(store, os.environ["BANK_DEMO_PASSWORD"])
    uvicorn.run(
        create_app(settings, store),
        host=os.environ.get("BANK_HOST", "127.0.0.1"),
        port=int(os.environ.get("BANK_PORT", "8080")),
        server_header=False,
    )


if __name__ == "__main__":
    main()
