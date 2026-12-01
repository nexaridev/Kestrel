"""PyInstaller GUI entrypoint; use python -m kestrel for CLI commands."""
from kestrel.app import main

if __name__ == "__main__":
    raise SystemExit(main())
