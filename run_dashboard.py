"""Launch the STRATUS FastAPI Backend & Cloud/IaC Security Operations Console."""

from __future__ import annotations

import argparse
import threading
import time
import urllib.request
import webbrowser

import uvicorn


def _open_browser_when_ready(host: str, port: int, timeout_s: int = 120) -> None:
    """Poll /api/health until Uvicorn is listening and ready, then open the dashboard."""
    browse_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    base_url = f"http://{browse_host}:{port}"
    health_url = f"{base_url}/api/health"
    deadline = time.monotonic() + timeout_s

    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(health_url, timeout=2) as resp:
                if resp.status == 200:
                    print(f"\n  [STRATUS] Dashboard is LIVE -> Opening {base_url}\n", flush=True)
                    webbrowser.open(base_url)
                    return
        except Exception:
            time.sleep(0.5)


def main() -> None:
    parser = argparse.ArgumentParser(description="Start the STRATUS Web Dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Bind port (default: 8000)")
    parser.add_argument(
        "--open",
        action="store_true",
        help="Automatically open the dashboard in your browser once the server is ready",
    )
    args = parser.parse_args()

    print(f"\n  STRATUS Security Operations Console -> http://{args.host}:{args.port}", flush=True)
    print("  [STRATUS] Loading offline CodeBERT v2 + Checkov (~15-35s on first boot)...", flush=True)

    if args.open:
        threading.Thread(
            target=_open_browser_when_ready,
            args=(args.host, args.port),
            daemon=True,
        ).start()

    uvicorn.run("src.api.server:app", host=args.host, port=args.port, reload=False)


if __name__ == "__main__":
    main()
