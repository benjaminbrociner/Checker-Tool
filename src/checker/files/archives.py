"""Archives: zip, 7z, gzip, tar. Unpacked in memory, inside the sandbox, within budget.

Bomb defences: declared sizes and compression ratio are checked before reading,
every read is bounded while it happens (declared sizes can lie), and all
unpacked bytes count against one shared budget across every nesting level.
"""

from __future__ import annotations

import io
import tarfile
import zipfile
import zlib
from typing import IO, TYPE_CHECKING

from checker.files.engine import BudgetExceededError, name_flags

if TYPE_CHECKING:
    from checker.files.engine import Context

CHUNK = 1 << 20
BOMB_MIN_BYTES = 10_000_000
ZIP_AES = 99


def read_bounded(fh: IO[bytes], limit: int) -> bytes:
    out = bytearray()
    while True:
        chunk = fh.read(min(CHUNK, limit + 1 - len(out)))
        if not chunk:
            return bytes(out)
        out.extend(chunk)
        if len(out) > limit:
            raise BudgetExceededError


def analyze(
    data: bytes, name: str | None, kind: str, ctx: Context, depth: int, where: str | None
) -> None:
    if kind == "zip":
        _zip(data, ctx, depth, where)
    elif kind == "7z":
        _sevenzip(data, ctx, depth, where)
    elif kind == "gzip":
        _gzip(data, name, ctx, depth, where)
    elif kind == "tar":
        _tar(data, ctx, depth, where)


def _is_bomb(declared: int, packed: int, ctx: Context) -> bool:
    return declared > BOMB_MIN_BYTES and declared / max(1, packed) > ctx.limits.max_ratio


# --- zip -----------------------------------------------------------------------
ZIP_METHODS = {0, 8, 12, 14}  # stored, deflate, bzip2, lzma: what Python can read
TOO_LARGE = "not_opened_too_large"
UNSUPPORTED = "not_opened_unsupported_method"
UNREADABLE = "not_opened_corrupt"


def read_member(fh: IO[bytes], ctx: Context) -> bytes | None:
    """Read one member within budget. None = this member alone is over the per-member
    limit (skip it, keep going); BudgetExceededError = the shared total ran out."""
    budget = ctx.member_budget()
    try:
        content = read_bounded(fh, budget)
    except BudgetExceededError:
        if budget >= ctx.limits.max_member_bytes:
            return None
        raise
    ctx.charge(len(content))
    return content


def open_zip_entry(
    zf: zipfile.ZipFile, info: zipfile.ZipInfo, ctx: Context
) -> tuple[bytes | None, str | None, str | None]:
    """(content, password used, reason it wasn't opened). Reason is a member flag,
    or "encrypted" when no supplied password worked."""
    encrypted = bool(info.flag_bits & 0x1)
    if info.compress_type == ZIP_AES:
        return None, None, "encrypted"  # AES zips: Python can't decrypt them
    if info.compress_type not in ZIP_METHODS:
        return None, None, UNSUPPORTED  # e.g. Deflate64 (9), PPMd (98)
    if info.file_size > ctx.member_budget():
        return None, None, TOO_LARGE  # over the per-item limit, or the total is used up
    candidates: list[str | None] = [None] if not encrypted else list(ctx.passwords)
    reason = "encrypted" if encrypted else UNREADABLE
    for password in candidates:
        try:
            with zf.open(info, pwd=password.encode() if password else None) as fh:
                content = read_member(fh, ctx)
        except (RuntimeError, zipfile.BadZipFile, zlib.error, ValueError, NotImplementedError,
                EOFError, OSError):  # fmt: skip
            continue  # wrong password or corrupt entry
        if content is None:
            return None, None, TOO_LARGE  # the declared size lied
        return content, password, None
    return None, None, reason


def open_zip_member(
    zf: zipfile.ZipFile, info: zipfile.ZipInfo, ctx: Context
) -> tuple[bytes | None, str | None]:
    """(content, password used). Content None = could not be opened."""
    content, password, _ = open_zip_entry(zf, info, ctx)
    return content, password


def _zip(data: bytes, ctx: Context, depth: int, where: str | None) -> None:
    zf = zipfile.ZipFile(io.BytesIO(data))
    infos = [i for i in zf.infolist() if not i.is_dir()]
    ctx.fact("archive_entries", len(infos), where)
    locked: list[str] = []
    unlocked: list[str] = []
    for info in infos:
        if ctx.limit_reached():
            break
        encrypted = bool(info.flag_bits & 0x1)
        if _is_bomb(info.file_size, info.compress_size, ctx):
            ctx.add(
                "file.archive_bomb",
                f"{info.filename}: claims {info.file_size:,} bytes from {info.compress_size:,} "
                "(decompression bomb); not unpacked",
                where=where,
            )
            continue
        content, password, reason = open_zip_entry(zf, info, ctx)
        if encrypted or reason == "encrypted":
            encrypted = True
            (unlocked if content is not None else locked).append(info.filename)
        flags = ["encrypted"] if encrypted else []
        if password:
            flags.append("opened_with_password")
        if reason and reason != "encrypted":
            flags.append(reason)
            if reason != TOO_LARGE:
                ctx.error(where, f"{info.filename[:200]}: {_REASONS[reason]}")
        ctx.member(content, info.filename, where, depth + 1, size=info.file_size,
                   encrypted=encrypted, flags=flags)  # fmt: skip
    _encrypted_finding(ctx, where, locked, unlocked)


_REASONS = {
    UNSUPPORTED: "compression method not supported (e.g. Deflate64); listed but not opened",
    UNREADABLE: "entry is corrupt and could not be read",
}


def _encrypted_finding(
    ctx: Context, where: str | None, locked: list[str], unlocked: list[str]
) -> None:
    if locked:
        ctx.add(
            "file.archive_encrypted",
            f"password-protected archive; {len(locked)} item(s) could not be opened "
            "(a common trick to get past mail scanners)",
            where=where,
            evidence=locked[:10],
        )
    elif unlocked:
        ctx.add(
            "file.archive_encrypted",
            "password-protected archive (opened with a supplied password and analyzed)",
            strength=0.6,
            where=where,
            evidence=unlocked[:10],
        )


# --- 7z ------------------------------------------------------------------------
def _sevenzip(data: bytes, ctx: Context, depth: int, where: str | None) -> None:
    import py7zr
    from py7zr.exceptions import PasswordRequired

    attempts: list[str | None] = [None, *ctx.passwords]
    listed: list[tuple[str, int]] = []
    encrypted = False  # seen evidence of encryption (vs. a merely corrupt archive)
    for password in attempts:
        try:
            with py7zr.SevenZipFile(io.BytesIO(data), mode="r", password=password) as arc:
                listed = [
                    (f.filename, int(f.uncompressed or 0)) for f in arc.list() if not f.is_directory
                ]
                encrypted = encrypted or arc.needs_password()
                if encrypted and password is None:
                    continue
                declared = sum(size for _, size in listed)
                packed = len(data)
                if _is_bomb(declared, packed, ctx):
                    detail = f"7z claims {declared:,} bytes from {packed:,} (decompression bomb)"
                    ctx.add("file.archive_bomb", f"{detail}; not unpacked", where=where)
                    return
                if declared > ctx.limits.max_total_bytes - ctx.unpacked:
                    # Solid archives decompress as one stream: can't skip single items.
                    for item, size in listed[: max(0, ctx.limits.max_members - ctx.member_count)]:
                        ctx.member(None, item, where, depth + 1, size=size,
                                   flags=[TOO_LARGE])  # fmt: skip
                    return
                factory = _BudgetFactory(ctx)
                # py7zr refuses "../x" names even in memory, which would sink the whole
                # archive: extract the safe names, list the unsafe ones (flagged).
                unsafe = [n for n, _ in listed if "path_traversal" in name_flags(n)]
                try:
                    # In memory via the budget factory; nothing is written to disk.
                    if unsafe:
                        safe = [n for n, _ in listed if n not in unsafe]
                        if safe:
                            arc.extract(targets=safe, factory=factory)
                    else:
                        arc.extractall(factory=factory)  # noqa: S202
                except BudgetExceededError:
                    raise  # a real overrun: no refund
                except Exception:
                    ctx.unpacked -= factory.charged  # wrong password: refund the garbage
                    raise
        except BudgetExceededError:
            raise
        except PasswordRequired:
            encrypted = True  # header-encrypted: even the names need the password
            continue
        except Exception:  # noqa: S112
            # A wrong password decrypts headers into garbage, and py7zr then fails with
            # whatever error that garbage triggers (TypeError, struct.error, CRC...).
            continue
        ctx.fact("archive_entries", len(listed), where)
        sizes = dict(listed)
        for name in unsafe:
            ctx.member(None, name, where, depth + 1, size=sizes.get(name, 0),
                       encrypted=bool(password), flags=["not_opened_unsafe_name"])  # fmt: skip
        for name, buf in factory.products.items():
            flags = ["encrypted", "opened_with_password"] if password else []
            content = None if buf.too_large else buf.getvalue()
            if buf.too_large:
                flags.append(TOO_LARGE)
            ctx.member(content, name, where, depth + 1, size=sizes.get(name, buf.written),
                       encrypted=bool(password), flags=flags)  # fmt: skip
        if factory.skipped:
            ctx.limit_reached()
        if password:
            _encrypted_finding(ctx, where, [], list(factory.products))
        return
    ctx.fact("archive_entries", len(listed), where)
    if not encrypted:
        ctx.error(where, "7z archive is corrupt or unsupported; contents not opened")
        ctx.fact("container", "7z archive could not be read (corrupt or unsupported)", where)
        return
    # Encrypted with an unknown password.
    for name, size in listed[: max(0, ctx.limits.max_members - ctx.member_count)]:
        ctx.member(None, name, where, depth + 1, size=size, encrypted=True, flags=["encrypted"])
    _encrypted_finding(ctx, where, [n for n, _ in listed] or ["(names are encrypted too)"], [])


class _BudgetIO:
    """py7zr writer. Every byte counts against the shared total (so a lying archive
    can't decompress forever); an item over the per-item limit, or past the item
    count limit, is drained without being kept."""

    def __init__(self, ctx: Context, keep: bool = True) -> None:
        self.ctx = ctx
        self.keep = keep
        self.too_large = False
        self.charged = 0
        self.written = 0
        self._buf = io.BytesIO()

    def write(self, s: bytes | bytearray) -> int:
        # Only the shared total is enforced here; one big chunk is allowed (and dropped).
        if self.ctx.unpacked + len(s) > self.ctx.limits.max_total_bytes:
            raise BudgetExceededError
        self.ctx.unpacked += len(s)
        self.charged += len(s)
        self.written += len(s)
        if self.keep and not self.too_large:
            if self.written > self.ctx.limits.max_member_bytes:
                self.too_large = True
                self._buf = io.BytesIO()
            else:
                self._buf.write(s)
        return len(s)

    def read(self, size: int | None = None) -> bytes:
        return self._buf.read(size)

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._buf.seek(offset, whence)

    def flush(self) -> None:
        return None

    def size(self) -> int:
        return self._buf.getbuffer().nbytes

    def close(self) -> None:
        return None

    def getvalue(self) -> bytes:
        return self._buf.getvalue()


class _BudgetFactory:
    def __init__(self, ctx: Context) -> None:
        self.ctx = ctx
        self.room = max(0, ctx.limits.max_members - ctx.member_count)
        self.products: dict[str, _BudgetIO] = {}
        self._drained: list[_BudgetIO] = []

    @property
    def skipped(self) -> int:
        return len(self._drained)

    @property
    def charged(self) -> int:
        return sum(p.charged for p in [*self.products.values(), *self._drained])

    def create(self, filename: str) -> _BudgetIO:
        if len(self.products) >= self.room:
            drained = _BudgetIO(self.ctx, keep=False)
            self._drained.append(drained)
            return drained
        product = _BudgetIO(self.ctx)
        self.products[filename] = product
        return product


# --- gzip / tar ----------------------------------------------------------------
def _gzip(data: bytes, name: str | None, ctx: Context, depth: int, where: str | None) -> None:
    budget = ctx.member_budget()
    out = bytearray()
    view = memoryview(data)
    pos = 0
    members = 0
    # A .gz may be several gzip members back to back; their outputs concatenate.
    # Input is fed in chunks so leftover data is never copied whole per member.
    while bytes(view[pos : pos + 2]) == b"\x1f\x8b" and members < 1000:
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        while not inflater.eof:
            chunk = view[pos : pos + CHUNK]
            if not chunk:
                break
            out += inflater.decompress(chunk, budget + 1 - len(out))
            if len(out) > budget or inflater.unconsumed_tail:
                raise BudgetExceededError
            pos += len(chunk) - len(inflater.unused_data)
        if not inflater.eof:
            ctx.error(where, "gzip stream is truncated")
            pos = len(data)  # the truncated member isn't "trailing data"
            break
        members += 1
    rest = view[pos:]
    if len(rest) and bytes(rest).strip(b"\x00"):
        ctx.fact("trailing_data", f"{len(rest):,} bytes after the gzip data", where)
    if len(out) > BOMB_MIN_BYTES and len(out) / max(1, len(data)) > ctx.limits.max_ratio:
        raise BudgetExceededError
    ctx.charge(len(out))
    ctx.member(bytes(out), _gunzipped_name(name), where, depth + 1)


def _gunzipped_name(name: str | None) -> str:
    if not name:
        return "data"
    lower = name.lower()
    if lower.endswith(".tgz"):
        return name[:-4] + ".tar"
    if lower.endswith(".gz"):
        return name[:-3] or "data"
    return name


def _tar(data: bytes, ctx: Context, depth: int, where: str | None) -> None:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        # Read headers lazily up to the cap (getmembers() would parse them all).
        members: list[tarfile.TarInfo] = []
        for _ in range(ctx.limits.max_members * 2):
            info = tar.next()
            if info is None:
                break
            if info.isfile():
                members.append(info)
        ctx.fact("archive_entries", len(members), where)
        for member in members:
            if ctx.limit_reached():
                break
            fh = tar.extractfile(member)  # in memory; never touches the filesystem
            if fh is None:
                continue
            content = None if member.size > ctx.member_budget() else read_member(fh, ctx)
            flags = [TOO_LARGE] if content is None else []
            ctx.member(content, member.name, where, depth + 1, size=member.size, flags=flags)
