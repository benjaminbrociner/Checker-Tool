"""Optional John the Ripper backend for hashes the built-in engine can't do
(bcrypt, sha512crypt, …).

Used only when `john` is on PATH (see crack.addons). John runs locally on hashes
already in hand; it is given its own throwaway pot and session so it touches
nothing of the user's, and it is bounded by a wall-clock timeout.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from checker.crack.models import HashCrackResult, HashEntry


def available() -> bool:
    return shutil.which("john") is not None


def _run(argv: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv (john path + our temp files), no shell
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def crack_with_john(entries: list[HashEntry], wordlist: Path, timeout: float) -> HashCrackResult:
    """Crack the unsupported entries with John. Mutates and returns them wrapped."""
    john = shutil.which("john")
    result = HashCrackResult(entries=entries, backend="john")
    targets = [e for e in entries if not e.supported and not e.cracked]
    if john is None or not targets or not wordlist.is_file():
        return result
    with tempfile.TemporaryDirectory(prefix="checker-john-") as tmp:
        tmpdir = Path(tmp)
        hashfile = tmpdir / "hashes.txt"
        pot = tmpdir / "john.pot"
        # Index each hash so we can map John's results back, even for bare hashes.
        hashfile.write_text(
            "".join(f"id{i}:{e.raw}\n" for i, e in enumerate(targets)), encoding="utf-8"
        )
        try:
            _run(
                [john, f"--wordlist={wordlist}", f"--pot={pot}",
                 "--session=" + str(tmpdir / "s"), str(hashfile)],
                timeout,
            )  # fmt: skip
            shown = _run([john, "--show", f"--pot={pot}", str(hashfile)], 30)
        except (subprocess.TimeoutExpired, OSError):
            result.timed_out = True
            return result
        cracked = _parse_show(shown.stdout)
        for i, entry in enumerate(targets):
            password = cracked.get(f"id{i}")
            if password is not None:
                entry.cracked = True
                entry.password = password
                entry.note = None
    return result


def _parse_show(output: str) -> dict[str, str]:
    """`john --show` prints "label:password:..." lines; take label -> password."""
    found: dict[str, str] = {}
    for line in output.splitlines():
        parts = line.split(":")
        if len(parts) >= 2 and parts[0].startswith("id") and parts[0][2:].isdigit():
            found[parts[0]] = parts[1]
    return found
