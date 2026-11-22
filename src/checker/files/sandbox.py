"""Run the analysis worker in a sandbox and get its (untrusted) result back.

Modes (CHECKER_SANDBOX):
  bwrap   bubblewrap: new user/pid/net/ipc/uts/cgroup namespaces (no network),
          no nested user namespaces, a seccomp syscall filter, only system
          libraries + the Python environment + the checker package visible
          read-only, no home directory (so no .env / API keys), empty
          environment, small private /tmp.
  docker  `docker run --network none --read-only --cap-drop ALL ...` with the
          Checker-Tool image, a fixed unprivileged uid, and no log files.
  auto    bwrap if it works on this machine, else docker if the image exists.

File analysis has no unsandboxed mode: without a sandbox, file contents are
not parsed (hash lookups still run). Email *headers and structure* (stdlib
parser) may fall back to a restricted subprocess (cleared environment,
rlimits, timeout); attachments are then not analyzed.

Everywhere: rlimits set by the worker itself, a wall-clock kill, an output cap,
and strict validation of whatever comes back.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import platform
import re
import shutil
import stat
import struct
import sys
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

import structlog

import checker
from checker.config import Settings
from checker.files.protocol import (
    MAX_RESPONSE_BYTES,
    Limits,
    WorkerRequest,
    WorkerResponse,
    WorkerResult,
)

log = structlog.get_logger(__name__)

FORGE_RULES = "yara-forge-core.yar"
BUNDLED_RULES = "checker-tool.yar"
SANDBOX_RULES_DIR = "/rules"
DOCKER_UID = "10001:10001"
NPROC_LIMIT = 32
_probe_cache: dict[str, bool] = {}


class SandboxUnavailableError(Exception):
    """Neither bubblewrap nor Docker can be used."""


class SandboxFailedError(Exception):
    """The worker crashed, timed out, or returned something invalid."""


@dataclass(frozen=True, slots=True)
class SandboxOutcome:
    result: WorkerResult
    mode: str


def rules_dir(settings: Settings) -> Path:
    return settings.data_dir / "rules"


def rule_files(settings: Settings) -> list[Path]:
    """Bundled rules first, then YARA Forge if `checker update-rules` was run."""
    bundled = Path(str(resources.files("checker.data").joinpath("yara", BUNDLED_RULES)))
    files = [bundled] if bundled.is_file() else []
    forge = rules_dir(settings) / FORGE_RULES
    if forge.is_file():
        files.append(forge)
    return files


# --- seccomp -----------------------------------------------------------------------
# x86_64 syscall numbers denied inside the sandbox: kernel attack surface a parser
# never needs (io_uring, BPF, keyrings, ptrace, mounts/namespaces, modules...).
_DENY_X86_64 = {
    101: "ptrace", 310: "process_vm_readv", 311: "process_vm_writev", 312: "kcmp",
    248: "add_key", 249: "request_key", 250: "keyctl", 321: "bpf", 298: "perf_event_open",
    323: "userfaultfd", 425: "io_uring_setup", 426: "io_uring_enter",
    427: "io_uring_register", 272: "unshare", 308: "setns", 165: "mount", 166: "umount2",
    155: "pivot_root", 161: "chroot", 428: "open_tree", 429: "move_mount", 430: "fsopen",
    431: "fsconfig", 432: "fsmount", 433: "fspick", 442: "mount_setattr", 246: "kexec_load",
    320: "kexec_file_load", 175: "init_module", 313: "finit_module", 176: "delete_module",
    303: "name_to_handle_at", 304: "open_by_handle_at", 179: "quotactl", 163: "acct",
    167: "swapon", 168: "swapoff", 169: "reboot", 103: "syslog", 172: "iopl", 173: "ioperm",
    135: "personality", 153: "vhangup", 134: "uselib", 164: "settimeofday",
    227: "clock_settime", 305: "clock_adjtime", 159: "adjtimex",
}  # fmt: skip
_SYS_SOCKET, _SYS_CLONE3 = 41, 435
_AF_UNIX = 1
_AUDIT_ARCH_X86_64 = 0xC000003E
_EPERM, _ENOSYS = 1, 38
_RET_ALLOW, _RET_ERRNO, _RET_KILL = 0x7FFF0000, 0x00050000, 0x80000000
_LD_W_ABS, _JEQ_K, _JGE_K, _RET_K = 0x20, 0x15, 0x35, 0x06


def seccomp_filter() -> bytes | None:
    """Classic-BPF seccomp program (x86_64 only; elsewhere the other layers remain)."""
    if platform.machine() not in ("x86_64", "AMD64"):
        return None
    prog: list[tuple[int, int, int, int]] = [
        (_LD_W_ABS, 0, 0, 4),  # arch
        (_JEQ_K, 1, 0, _AUDIT_ARCH_X86_64),
        (_RET_K, 0, 0, _RET_KILL),
        (_LD_W_ABS, 0, 0, 0),  # syscall nr
        (_JGE_K, 0, 1, 0x40000000),  # x32 ABI: refuse
        (_RET_K, 0, 0, _RET_KILL),
    ]
    for nr in sorted(_DENY_X86_64):
        prog += [(_JEQ_K, 0, 1, nr), (_RET_K, 0, 0, _RET_ERRNO | _EPERM)]
    # clone3 -> ENOSYS so libc falls back to clone (whose namespaces bwrap blocks).
    prog += [(_JEQ_K, 0, 1, _SYS_CLONE3), (_RET_K, 0, 0, _RET_ERRNO | _ENOSYS)]
    # socket(): only AF_UNIX (there's no network anyway; this narrows kernel surface).
    prog += [
        (_JEQ_K, 0, 3, _SYS_SOCKET),
        (_LD_W_ABS, 0, 0, 16),  # args[0] low 32 bits (little-endian)
        (_JEQ_K, 1, 0, _AF_UNIX),
        (_RET_K, 0, 0, _RET_ERRNO | _EPERM),
        (_RET_K, 0, 0, _RET_ALLOW),
    ]
    return b"".join(struct.pack("<HBBI", c, jt, jf, k) for c, jt, jf, k in prog)


# --- command lines -------------------------------------------------------------------
def _readonly_paths() -> list[Path]:
    """What the worker's Python needs: interpreter, venv, and ONLY the checker package."""
    package = Path(checker.__file__).resolve().parent
    paths = {Path(sys.prefix), Path(sys.base_prefix), package}
    found = sorted(p for p in paths if p.exists())
    for path in found:
        # Never let a project checkout (with its .env) into the sandbox.
        if (path / ".env").exists() and path not in (Path("/usr"), Path("/")):
            raise SandboxUnavailableError(f"refusing to expose {path}: it contains a .env file")
    return found


def bwrap_argv(settings: Settings, rules: list[Path], seccomp_fd: int | None = None) -> list[str]:
    argv = [
        "bwrap",
        "--unshare-all",  # user, pid, net, ipc, uts, cgroup namespaces: no network at all
        "--unshare-user",  # explicit: --disable-userns requires it
        "--disable-userns",  # and no nested user namespaces inside
        "--die-with-parent",
        "--new-session",  # no TIOCSTI into the parent's terminal
        "--cap-drop", "ALL",
        "--clearenv",  # no API keys or anything else from our environment
        "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
        "--setenv", "HOME", "/tmp",
        "--setenv", "CHECKER_SANDBOX_MEMORY_MB", str(settings.sandbox_memory_mb),
        "--setenv", "CHECKER_SANDBOX_CPU_SECONDS", str(int(settings.sandbox_timeout)),
        "--setenv", "CHECKER_SANDBOX_NPROC", str(NPROC_LIMIT),
        "--hostname", "sandbox",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind-try", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/bin", "/bin",
        "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--proc", "/proc",
        "--dev", "/dev",
        "--size", str(1024 * 1024), "--tmpfs", "/dev/shm",
        "--size", str(16 * 1024 * 1024), "--tmpfs", "/tmp",
        "--chdir", "/tmp",
    ]  # fmt: skip
    for path in _readonly_paths():
        argv += ["--ro-bind", str(path), str(path)]
    for index, rule in enumerate(rules):
        argv += ["--ro-bind", str(rule), f"{SANDBOX_RULES_DIR}/{index}.yar"]
    if seccomp_fd is not None:
        argv += ["--seccomp", str(seccomp_fd)]
    return [*argv, sys.executable, "-I", "-m", "checker.files.worker"]


def docker_argv(settings: Settings, rules: list[Path], name: str) -> list[str]:
    argv = [
        "docker", "run", "--rm", "-i", "--name", name,
        "--network", "none",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", "64",
        "--memory", f"{settings.sandbox_memory_mb}m",
        "--memory-swap", f"{settings.sandbox_memory_mb}m",
        "--cpus", "1",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
        "--user", DOCKER_UID,  # never our own uid (or root) inside the container
        "--log-driver", "none",  # results are never written to the Docker host's disk
        "--env", f"CHECKER_SANDBOX_MEMORY_MB={settings.sandbox_memory_mb}",
        "--env", f"CHECKER_SANDBOX_CPU_SECONDS={int(settings.sandbox_timeout)}",
        "--entrypoint", "python",
    ]  # fmt: skip
    for index, rule in enumerate(rules):
        argv += ["--volume", f"{rule}:{SANDBOX_RULES_DIR}/{index}.yar:ro"]
    return [*argv, settings.sandbox_image, "-I", "-m", "checker.files.worker"]


def restricted_argv() -> list[str]:
    """No sandbox: a bare subprocess (cleared env, self-imposed rlimits). Email parsing only."""
    return [sys.executable, "-I", "-m", "checker.files.worker"]


def _ensure_world_readable(rules: list[Path]) -> None:
    # Docker runs the worker as uid 10001; the rules are public data.
    for rule in rules:
        with contextlib.suppress(OSError):
            mode = rule.stat().st_mode
            if not mode & stat.S_IROTH:
                rule.chmod(mode | stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)


# --- mode selection --------------------------------------------------------------------
async def _quiet_run(
    argv: list[str], seconds: float = 20.0, pass_fds: tuple[int, ...] = ()
) -> bool:
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL, pass_fds=pass_fds,
        )  # fmt: skip
    except OSError:
        return False
    try:
        return await asyncio.wait_for(proc.wait(), seconds) == 0
    except TimeoutError:
        proc.kill()
        return False


async def _bwrap_works(settings: Settings) -> bool:
    if "bwrap" not in _probe_cache:
        ok = shutil.which("bwrap") is not None
        if ok:
            with _seccomp_fd() as fd:
                argv = bwrap_argv(settings, [], fd)
                # Same sandbox, but just prove the interpreter starts inside it.
                head = argv[: argv.index(sys.executable)]
                argv = [*head, sys.executable, "-I", "-c", "import checker.files.worker"]
                ok = await _quiet_run(argv, pass_fds=(fd,) if fd is not None else ())
        _probe_cache["bwrap"] = ok
    return _probe_cache["bwrap"]


async def _docker_works(settings: Settings) -> bool:
    key = f"docker:{settings.sandbox_image}"
    if key not in _probe_cache:
        ok = shutil.which("docker") is not None and await _quiet_run(
            ["docker", "image", "inspect", settings.sandbox_image]
        )
        _probe_cache[key] = ok
    return _probe_cache[key]


async def choose_mode(settings: Settings) -> str:
    if settings.sandbox in ("auto", "bwrap") and await _bwrap_works(settings):
        return "bwrap"
    if settings.sandbox in ("auto", "docker") and await _docker_works(settings):
        return "docker"
    hint = {
        "bwrap": "bubblewrap (bwrap) is missing or not permitted on this system",
        "docker": f"Docker or the image '{settings.sandbox_image}' is not available",
        "auto": "install bubblewrap (sudo apt install bubblewrap) or build the Docker image",
    }[settings.sandbox]
    raise SandboxUnavailableError(f"No sandbox available: {hint}.")


@contextlib.contextmanager
def _seccomp_fd() -> Iterator[int | None]:
    program = seccomp_filter()
    if program is None:
        yield None
        return
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, program)
    finally:
        os.close(write_fd)
    try:
        yield read_fd
    finally:
        with contextlib.suppress(OSError):
            os.close(read_fd)


# --- running ---------------------------------------------------------------------------
async def run_worker(
    request: WorkerRequest,
    data: bytes,
    settings: Settings,
    *,
    allow_restricted: bool = False,
    rules: list[Path] | None = None,
    trailer: bytes = b"",
) -> tuple[WorkerResponse, str]:
    """Run one worker request. Returns (validated response, mode used).

    allow_restricted: if no sandbox exists, run in a bare restricted subprocess
    (only for the stdlib email parser; never for file analysis).
    rules: rule files to mount instead of the installed ones (validating a download).
    """
    try:
        mode = await choose_mode(settings)
    except SandboxUnavailableError:
        if not allow_restricted:
            raise
        mode = "restricted"
    if mode == "restricted":
        rules = []
    elif rules is None:
        rules = rule_files(settings)
    request = request.model_copy(
        update={"rule_files": [f"{SANDBOX_RULES_DIR}/{i}.yar" for i in range(len(rules))]}
    )
    header = request.model_dump_json().encode() + b"\n"
    container = f"checker-sbx-{uuid.uuid4().hex[:12]}"
    seconds = settings.sandbox_timeout + 15
    with _seccomp_fd() as fd:
        if mode == "bwrap":
            argv, pass_fds, env = bwrap_argv(settings, rules, fd), ((fd,) if fd else ()), None
        elif mode == "docker":
            _ensure_world_readable(rules)
            argv, pass_fds, env = docker_argv(settings, rules, container), (), None
        else:
            argv, pass_fds = restricted_argv(), ()
            env = {
                "PYTHONDONTWRITEBYTECODE": "1",
                "CHECKER_SANDBOX_MEMORY_MB": str(settings.sandbox_memory_mb),
                "CHECKER_SANDBOX_CPU_SECONDS": str(int(settings.sandbox_timeout)),
            }
        try:
            raw = await _run(
                argv, header, data, seconds, pass_fds=pass_fds, env=env, trailer=trailer
            )
        except TimeoutError:
            raise SandboxFailedError(
                f"analysis timed out after {settings.sandbox_timeout:g}s"
            ) from None
        finally:
            if mode == "docker":
                # Whatever happened, make sure the container is gone.
                await _quiet_run(["docker", "rm", "-f", container], seconds=15)
    try:
        response = WorkerResponse.model_validate_json(raw)
    except ValueError:
        raise SandboxFailedError("the sandbox returned an invalid result") from None
    if not response.ok:
        raise SandboxFailedError(response.error or "the analysis failed")
    if response.mode != request.mode:
        raise SandboxFailedError("the sandbox answered a different request")
    return response, mode


async def analyze_in_sandbox(
    data: bytes,
    filename: str | None,
    settings: Settings,
    passwords: list[str],
    limits: Limits | None = None,
) -> SandboxOutcome:
    """Static analysis of one file. Raises SandboxUnavailableError or SandboxFailedError."""
    request = WorkerRequest(
        mode="file",
        filename=filename[:300] if filename else None,
        size=len(data),
        passwords=[p[:300] for p in passwords[:20]],
        limits=limits or default_limits(settings),
    )
    response, mode = await run_worker(request, data, settings)
    if response.result is None:
        raise SandboxFailedError("the sandbox returned no result")
    return SandboxOutcome(result=response.result, mode=mode)


def default_limits(settings: Settings) -> Limits:
    # Return partial results comfortably before the hard kill.
    return Limits(deadline_seconds=max(5.0, settings.sandbox_timeout - 10))


async def _run(
    argv: list[str],
    header: bytes,
    data: bytes,
    seconds: float,
    *,
    pass_fds: tuple[int, ...] = (),
    env: dict[str, str] | None = None,
    trailer: bytes = b"",
) -> bytes:
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        start_new_session=True,
        pass_fds=pass_fds,
        env=env,
    )
    assert proc.stdin is not None and proc.stdout is not None
    stdin, stdout = proc.stdin, proc.stdout

    async def feed() -> None:
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            stdin.write(header)
            stdin.write(data)  # no concatenated copy of the (possibly large) input
            if trailer:
                await stdin.drain()
                stdin.write(trailer)
            await stdin.drain()
        with contextlib.suppress(BrokenPipeError, ConnectionResetError):
            stdin.close()

    async def collect() -> bytes:
        out = bytearray()
        while chunk := await stdout.read(65536):
            out.extend(chunk)
            if len(out) > MAX_RESPONSE_BYTES:
                raise SandboxFailedError("the sandbox produced too much output")
        return bytes(out)

    try:
        _, out = await asyncio.wait_for(asyncio.gather(feed(), collect()), seconds)
        await asyncio.wait_for(proc.wait(), 10)
    except BaseException:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(proc.wait(), 5)
        raise
    if not out:
        raise SandboxFailedError(f"the sandbox exited without a result (code {proc.returncode})")
    return out


def describe(mode: str) -> str:
    return {
        "bwrap": (
            "bubblewrap sandbox: no network, no home directory or API keys, syscall filter, "
            "memory/CPU limits"
        ),
        "docker": "Docker sandbox: --network none, read-only, all capabilities dropped",
        "restricted": "restricted subprocess (no sandbox available): cleared environment, limits",
    }.get(mode, mode)


ALLOWED_YARA_MODULES = frozenset({"pe", "elf", "math", "hash", "dotnet", "time", "string"})
# Comments and string literals are consumed first, so an `import "x"` anywhere
# else (mid-line, after a rule, after a comment) is still found.
_YARA_TOKENS = re.compile(
    r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"|\bimport\s*"((?:\\.|[^"\\\n])*)"', re.DOTALL
)


def disallowed_modules(source: str) -> set[str]:
    """YARA modules a rule set imports that we don't allow (e.g. "console" prints).
    Errs on the side of refusing: anything import-like outside comments/strings counts."""
    found = {m.group(1) for m in _YARA_TOKENS.finditer(source) if m.group(1) is not None}
    return {m for m in found if m not in ALLOWED_YARA_MODULES}
