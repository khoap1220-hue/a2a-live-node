"""CLI entrypoint for `python -B -m a2a_live_node`."""

from __future__ import annotations

from .server import main

if __name__ == "__main__":
    raise SystemExit(main())
