"""NexShield Unified Runner.

Starts the integrated NexShield Flask backend + HTML frontend server
on a single URL and optionally opens it in your default browser.

Usage:
    python run_nexshield.py
    python run_nexshield.py --port 5000 --no-browser
    python run_nexshield.py --host 0.0.0.0 --port 8080 --debug
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import sys
import threading
import webbrowser
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
BACKEND_FILE = BASE_DIR / "NexShield_completebackend.py"
FRONTEND_FILE = BASE_DIR / "NexShield_completefrontend.html"

REQUIRED_MODULES = {
    "flask": "flask",
    "flask_cors": "flask-cors",
    "itsdangerous": "itsdangerous",
    "werkzeug": "werkzeug",
}


def check_environment() -> bool:
    """Verify required files and Python dependencies before launch."""
    ok = True

    if not BACKEND_FILE.is_file():
        print(f"[ERROR] Missing backend file: {BACKEND_FILE}")
        ok = False
    if not FRONTEND_FILE.is_file():
        print(f"[ERROR] Missing frontend file: {FRONTEND_FILE}")
        ok = False

    missing_packages = [
        pip_name
        for module_name, pip_name in REQUIRED_MODULES.items()
        if importlib.util.find_spec(module_name) is None
    ]
    if missing_packages:
        print(f"[ERROR] Missing Python package(s): {', '.join(missing_packages)}")
        print(f"        Install with: python -m pip install {' '.join(missing_packages)}")
        ok = False

    return ok


def open_browser_later(url: str, delay_seconds: float = 1.2) -> None:
    """Open the running web application in the default browser after startup."""
    def _open() -> None:
        try:
            webbrowser.open(url)
        except Exception:
            pass

    timer = threading.Timer(delay_seconds, _open)
    timer.daemon = True
    timer.start()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run integrated NexShield frontend + backend.")
    parser.add_argument("--host", default=os.getenv("HOST", "127.0.0.1"), help="Host to bind (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=int(os.getenv("PORT", "5000")), help="Port to listen on (default: 5000).")
    parser.add_argument("--debug", action="store_true", help="Enable Flask debug mode.")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open the browser.")
    args = parser.parse_args()

    if not check_environment():
        return 1

    # Ensure imports resolve from the project folder and honor chosen settings
    if str(BASE_DIR) not in sys.path:
        sys.path.insert(0, str(BASE_DIR))

    import NexShield_completebackend as backend

    backend.initialize_database()

    display_host = "127.0.0.1" if args.host in {"0.0.0.0", "::"} else args.host
    app_url = f"http://{display_host}:{args.port}"

    print("=" * 60)
    print("  NexShield — Integrated Platform")
    print("  Detect. Explain. Protect.")
    print("=" * 60)
    print(f"  Main Application : {app_url}/")
    print(f"  Admin Console    : {app_url}/admin")
    print(f"  API Overview     : {app_url}/api")
    print(f"  Health Check     : {app_url}/api/health")
    print(f"  Database         : {Path(backend.DATABASE).resolve()}")
    print("  Press CTRL+C to stop the server.")
    print("=" * 60)

    if not args.no_browser:
        open_browser_later(app_url)

    backend.app.run(
        host=args.host,
        port=args.port,
        debug=args.debug,
        use_reloader=False,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
