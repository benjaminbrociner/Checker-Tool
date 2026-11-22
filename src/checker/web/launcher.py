"""`checker-app`: start the local HUD server and open it in an app window.

Lifecycle:
  * Already running? Just open another window and exit. The running instance's
    port and a random secret are recorded in <data_dir>/hud-instance.json (0600),
    so it's found even if it had to move port, and it must prove it knows the
    secret (HMAC over a fresh nonce): another local program squatting on the
    port can't pass itself off as the HUD.
  * Two launches at once: a lock file serializes port choice and binding, and
    the socket is bound before it's handed to the server (no check-then-bind gap).
  * Configured port taken by another program? Use the next free port
    (unless --port was given explicitly).
  * Chrome/Chromium found? Open a chromeless --app window with its own profile;
    closing the window stops the server.
  * Otherwise open the default browser; the server stops after
    CHECKER_IDLE_SHUTDOWN_MINUTES without activity (the HUD sends heartbeats).
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hmac
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from collections.abc import Iterator
from pathlib import Path

import httpx
import uvicorn
from fastapi import FastAPI

from checker import APP_NAME
from checker.config import Settings, get_settings
from checker.logging_setup import configure_logging
from checker.web.app import create_app, instance_proof

CHROMIUM_BROWSERS = (
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "brave-browser",
    "microsoft-edge",
)
# If the browser process returns this fast, it handed the window to an
# already-running instance, so its exit says nothing about the window closing.
HANDOFF_SECONDS = 3.0
PORT_SEARCH = 20  # how many ports after the configured one to try
INSTANCE_FILE = "hud-instance.json"
LOCK_FILE = "hud-instance.lock"
LOCK_WAIT_SECONDS = 30


def _url_host(settings: Settings) -> str:
    """Host part of the HUD URL: the address actually bound (IPv6 in brackets)."""
    host = settings.web_host.strip("[]")
    if host == "localhost":
        return "127.0.0.1"  # bind_socket binds "localhost" as IPv4
    return f"[{host}]" if ":" in host else host


def _existing_instance(url: str, secret: str | None = None) -> bool:
    """True only if the server at `url` is *our* HUD (it can prove it knows the secret)."""
    if not secret:
        return False
    nonce = secrets.token_hex(16)
    try:
        resp = httpx.get(f"{url}api/instance", params={"nonce": nonce}, timeout=1.0)
        proof = resp.json().get("proof") if resp.status_code == 200 else None
    except (httpx.HTTPError, ValueError, AttributeError):
        return False
    port = httpx.URL(url).port
    if not isinstance(proof, str) or port is None:
        return False
    return hmac.compare_digest(proof, instance_proof(secret, port, nonce))


def _family(host: str) -> socket.AddressFamily:
    return socket.AF_INET6 if ":" in host.strip("[]") else socket.AF_INET


def bind_socket(host: str, port: int) -> socket.socket | None:
    """Bind + listen like uvicorn would (SO_REUSEADDR, so TIME_WAIT isn't "busy")."""
    sock = socket.socket(_family(host), socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host.strip("[]"), port))
        sock.listen(2048)
    except OSError:
        sock.close()
        return None
    return sock


def _port_free(host: str, port: int) -> bool:
    sock = bind_socket(host, port)
    if sock is None:
        return False
    sock.close()
    return True


def _instance_file(settings: Settings) -> Path:
    return settings.data_dir / INSTANCE_FILE


def _recorded(settings: Settings) -> tuple[int | None, str | None]:
    try:
        data = json.loads(_instance_file(settings).read_text(encoding="utf-8"))
        port = int(data["port"])
        secret = data.get("secret")
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None, None
    if not 0 < port < 65536:
        return None, None
    return port, secret if isinstance(secret, str) and len(secret) >= 32 else None


def _recorded_port(settings: Settings) -> int | None:
    return _recorded(settings)[0]


def _write_instance(settings: Settings, port: int, secret: str | None = None) -> None:
    path = _instance_file(settings)
    with contextlib.suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"port": port, "pid": os.getpid(), "secret": secret}, fh)
        os.replace(tmp, path)


def _clear_instance(settings: Settings, port: int) -> None:
    if _recorded_port(settings) == port:
        with contextlib.suppress(OSError):
            _instance_file(settings).unlink()


@contextlib.contextmanager
def _launch_lock(settings: Settings) -> Iterator[None]:
    """Serialize concurrent launches (double-clicked app icon) on this machine."""
    settings.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(settings.data_dir / LOCK_FILE, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        deadline = time.monotonic() + LOCK_WAIT_SECONDS
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > deadline:
                    break  # a stuck launcher shouldn't block us forever
                time.sleep(0.1)
        yield
    finally:
        os.close(fd)  # releases the lock


def _url(settings: Settings, port: int) -> str:
    return f"http://{_url_host(settings)}:{port}/"


def choose_port(settings: Settings, explicit: int | None) -> tuple[int, bool]:
    """(port, already_running). Raises SystemExit if nothing usable is found."""
    recorded, secret = _recorded(settings)
    if explicit is not None:
        if _existing_instance(_url(settings, explicit), secret):
            return explicit, True
        if not _port_free(settings.web_host, explicit):
            sys.exit(f"Port {explicit} is in use by another program.")
        return explicit, False

    candidates = [settings.web_port]
    if recorded is not None and recorded != settings.web_port:
        candidates.insert(0, recorded)
    for port in candidates:
        if _existing_instance(_url(settings, port), secret):
            return port, True

    for port in range(settings.web_port, min(settings.web_port + PORT_SEARCH, 65535) + 1):
        if _port_free(settings.web_host, port):
            if port != settings.web_port:
                print(
                    f"Port {settings.web_port} is used by another program; using {port}.",
                    flush=True,
                )
            return port, False
    sys.exit(
        f"Ports {settings.web_port}-{settings.web_port + PORT_SEARCH} are all in use. "
        "Set CHECKER_WEB_PORT to a free port."
    )


def asset_version() -> str:
    """A token that changes whenever the HUD's static files change (cache-buster)."""
    static = Path(__file__).parent / "static"
    latest = 0.0
    for name in ("index.html", "app.js", "style.css"):
        try:
            latest = max(latest, (static / name).stat().st_mtime)
        except OSError:
            continue
    return str(int(latest))


def _clear_window_cache(profile: Path) -> None:
    """Drop the app window's HTTP cache so a code update can't be masked by a stale asset.

    Safe: this profile belongs only to Checker-Tool's own window, not the user's browser.
    """
    for sub in ("Cache", "Code Cache", "GPUCache", "Default/Cache", "Default/Code Cache"):
        with contextlib.suppress(OSError):
            shutil.rmtree(profile / sub, ignore_errors=True)


def _open_window(url: str, settings: Settings) -> subprocess.Popen[bytes] | None:
    """Open the HUD. Returns the browser process if it's a dedicated app window."""
    if settings.app_window:
        exe = next((p for b in CHROMIUM_BROWSERS if (p := shutil.which(b))), None)
        if exe:
            profile = settings.data_dir / "app-window-profile"
            profile.mkdir(parents=True, exist_ok=True, mode=0o700)
            _clear_window_cache(profile)
            sep = "&" if "?" in url else "?"
            return subprocess.Popen(  # noqa: S603 - fixed argv, no shell
                [
                    exe,
                    f"--app={url}{sep}v={asset_version()}",
                    f"--user-data-dir={profile}",
                    "--class=CheckerTool",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--window-size=1440,920",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
    webbrowser.open(url)
    return None


def _supervise(
    server: uvicorn.Server,
    app: FastAPI,
    url: str,
    open_window: bool,
    settings: Settings,
    started_event: threading.Event | None = None,
) -> None:
    deadline = time.monotonic() + 15
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.1)
    if started_event is not None:
        started_event.set()
    if not server.started or not open_window:
        return
    print(f"{APP_NAME} HUD running at {url}  (Ctrl+C to stop)", flush=True)

    started = time.monotonic()
    proc = _open_window(url, settings)
    if proc is not None:
        proc.wait()
        if time.monotonic() - started > HANDOFF_SECONDS:
            server.should_exit = True  # the app window was closed
            return
    _idle_watch(server, app, settings)


def _idle_watch(server: uvicorn.Server, app: FastAPI, settings: Settings) -> None:
    limit = settings.idle_shutdown_minutes * 60
    if limit <= 0:
        return
    while not server.should_exit:
        time.sleep(15)
        idle = time.monotonic() - app.state.last_activity
        if idle > limit:
            print(f"No activity for {settings.idle_shutdown_minutes:g} min; stopping.", flush=True)
            server.should_exit = True


def run(open_window: bool = True, port: int | None = None) -> None:
    settings = get_settings()
    configure_logging(settings)
    if not settings.web_host_is_loopback and not settings.allow_remote:
        sys.exit(
            f"Refusing to bind to {settings.web_host}: the HUD has no authentication. "
            "Set CHECKER_ALLOW_REMOTE=true only behind an authenticating proxy."
        )
    started = threading.Event()
    lock = _launch_lock(settings)
    lock.__enter__()
    try:
        port, running = choose_port(settings, port)
        url = _url(settings, port)
        if running:
            lock.__exit__(None, None, None)
            if open_window:
                _open_window(url, settings)
            print(f"{APP_NAME} is already running at {url}")
            return
        sock = bind_socket(settings.web_host, port)
        if sock is None:
            sys.exit(f"Port {port} was taken just now; try again.")
        secret = secrets.token_hex(32)
        _write_instance(settings, port, secret)
    except BaseException:
        lock.__exit__(None, None, None)
        raise

    app = create_app(settings, instance_secret=secret)
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host=settings.web_host,
            port=port,
            log_level="warning",
            access_log=False,  # no request lines (and no indicators) in logs
            server_header=False,
        )
    )
    threading.Thread(
        target=_supervise, args=(server, app, url, open_window, settings, started), daemon=True
    ).start()
    # Hold the launch lock until the server answers (or gave up starting), so a
    # second launch waits and then finds this instance instead of racing it.
    threading.Thread(
        target=lambda: (started.wait(20), lock.__exit__(None, None, None)), daemon=True
    ).start()
    # uvicorn re-raises SIGTERM after a graceful shutdown; with the default handler
    # that kills us before the cleanup below runs. Make the re-raise harmless.
    signal.signal(signal.SIGTERM, lambda *_: setattr(server, "should_exit", True))
    try:
        server.run(sockets=[sock])
    finally:
        sock.close()
        _clear_instance(settings, port)


def main() -> None:
    parser = argparse.ArgumentParser(prog="checker-app", description=f"Open the {APP_NAME} HUD.")
    parser.add_argument("--no-browser", action="store_true", help="only start the server")
    parser.add_argument("--port", type=int, default=None, help="override CHECKER_WEB_PORT")
    args = parser.parse_args()
    run(open_window=not args.no_browser, port=args.port)


if __name__ == "__main__":
    main()
