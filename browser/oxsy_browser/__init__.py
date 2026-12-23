"""0xSY-Agent browser sidecar.

Wraps browser-use (BrowserSession + Tools registry, no LLM Agent loop) as a
stdio JSON Lines JSON-RPC browser execution engine and captures browser
HTTP(S) traffic via CDP (Network domain).
"""

from __future__ import annotations

__version__ = "0.1.0"


def browser_use_version() -> str:
    """Return the installed browser-use distribution version."""
    try:
        from importlib.metadata import version

        return version("browser-use")
    except Exception:
        try:
            import browser_use  # type: ignore

            return str(getattr(browser_use, "__version__", "unknown"))
        except Exception:
            return "unknown"
