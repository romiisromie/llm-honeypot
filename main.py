"""Entry point: ``uvicorn main:app`` or ``python main.py``."""

from honeypot.app import app
from honeypot.__main__ import main

__all__ = ["app"]

if __name__ == "__main__":
    main()
