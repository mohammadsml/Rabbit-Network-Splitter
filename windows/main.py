"""Entry point for Rabbit Network Splitter (Windows)."""

import os
import sys

# Ensure package root is importable when run directly or via PyInstaller
if getattr(sys, "frozen", False):
    BASE_DIR = getattr(sys, "_MEIPASS", os.path.dirname(sys.executable))
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))

if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from rabbit_windows.app import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
