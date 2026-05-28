from __future__ import annotations

import argparse
import json
import socket
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(PROJECT_ROOT / "vendor" / "sqlmap") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "vendor" / "sqlmap"))

from agent_app.runtime.state import ChallengeInput, create_initial_state
from agent_app.tools.handlers.recon_tools import run_dirsearch
from agent_app.tools.handlers.exploit_tools import run_sqlmap
from extra.vulnserver import vulnserver


class _DirsearchSmokeHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"home")
            return

        if self.path in {"/admin", "/admin/"}:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"admin panel")
            return

        if self.path == "/backup.zip":
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.end_headers()
            self.wfile.write(b"PK\x03\x04demo")
            return

        self.send_response(404)
        self.end_headers()
        self.wfile.write(b"not found")

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run local tool smokes for the CTF agent.")
    parser.add_argument("tool", choices=["dirsearch", "sqlmap"])
    parser.add_argument("--timeout-s", type=int, default=90)
    parser.add_argument("--keep-workspace", action="store_true")
    return parser


def build_state(target_url: str, description: str) -> tuple[object, tempfile.TemporaryDirectory]:
    state = create_initial_state(ChallengeInput(target_url=target_url, description=description))
    tmpdir = tempfile.TemporaryDirectory()
    artifacts_dir = Path(tmpdir.name) / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    state.runtime.run_dir = tmpdir.name
    state.runtime.artifacts_dir = str(artifacts_dir)
    return state, tmpdir


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def run_dirsearch_smoke(timeout_s: int, *, keep_workspace: bool) -> dict[str, object]:
    server = HTTPServer(("127.0.0.1", 0), _DirsearchSmokeHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    state, tmpdir = build_state(base_url, "local dirsearch smoke")

    try:
        result = run_dirsearch({"url": base_url, "threads": 1, "timeout_s": timeout_s}, state)
        return {
            "summary": result["summary"],
            "hit_count": result["data"]["hit_count"],
            "interesting_paths": result["data"]["interesting_paths"],
            "stdout_preview": result["data"]["stdout_preview"],
            "stderr_preview": result["data"]["stderr_preview"],
            "artifacts": [artifact["path"] for artifact in result["artifacts"]],
            "workspace": tmpdir.name if keep_workspace else None,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        if not keep_workspace:
            tmpdir.cleanup()


def run_sqlmap_smoke(timeout_s: int, *, keep_workspace: bool) -> dict[str, object]:
    port = find_free_port()
    vulnserver.init(quiet=True)
    thread = threading.Thread(target=vulnserver.run, kwargs={"address": "127.0.0.1", "port": port}, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}/"
    state, tmpdir = build_state(f"{base_url}?id=1", "local sqlmap smoke")

    try:
        wait_for_http(base_url, timeout_s=10)
        result = run_sqlmap(
            {
                "url": f"{base_url}?id=1",
                "parameter": "id",
                "technique": "BU",
                "timeout_s": timeout_s,
                "sqlmap_args": ["--banner"],
            },
            state,
        )
        return {
            "summary": result["summary"],
            "dbms": result["data"]["dbms"],
            "banner": result["data"]["banner"],
            "injection_points": result["data"]["injection_points"],
            "stdout_preview": result["data"]["stdout_preview"],
            "stderr_preview": result["data"]["stderr_preview"],
            "artifacts": [artifact["path"] for artifact in result["artifacts"]],
            "workspace": tmpdir.name if keep_workspace else None,
        }
    finally:
        if getattr(vulnserver, "_server", None) is not None:
            vulnserver._server.shutdown()
            vulnserver._server.server_close()
        thread.join(timeout=2)
        if not keep_workspace:
            tmpdir.cleanup()


def wait_for_http(base_url: str, *, timeout_s: int) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            host = "127.0.0.1"
            port = int(base_url.rsplit(":", 1)[1].rstrip("/"))
            if sock.connect_ex((host, port)) == 0:
                return
        time.sleep(0.1)
    raise RuntimeError(f"local target did not start within {timeout_s}s: {base_url}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.tool == "dirsearch":
        payload = run_dirsearch_smoke(args.timeout_s, keep_workspace=args.keep_workspace)
    else:
        payload = run_sqlmap_smoke(args.timeout_s, keep_workspace=args.keep_workspace)
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
