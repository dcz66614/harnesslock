"""Atomic writes and content-addressed storage for harnesslock."""

import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile

from .canonical import sha256_hex
from .errors import LockError

FILE_SNAPSHOTS = "file-snapshots"
SNAPSHOTS = "snapshots"
_STORE_SUBDIRS = (SNAPSHOTS, FILE_SNAPSHOTS, "quarantine")


def utc_timestamp() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def private_directory(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    mode = path.lstat().st_mode
    if not stat.S_ISDIR(mode):
        raise LockError(f"Store path is not a directory: {path}")
    if os.name == "nt":
        # Python's chmod on Windows can clear the read-only flag, but cannot set an ACL.
        if not mode & stat.S_IWRITE:
            path.chmod(0o700)
            if not path.lstat().st_mode & stat.S_IWRITE:
                raise LockError(f"Cannot make store directory writable: {path}")
    elif stat.S_IMODE(mode) != 0o700:
        path.chmod(0o700)
        if stat.S_IMODE(path.lstat().st_mode) != 0o700:
            raise LockError(f"Cannot set store directory permissions to 0700: {path}")


def prepare_store(store_dir: Path) -> None:
    private_directory(store_dir)
    for directory in _STORE_SUBDIRS:
        private_directory(store_dir / directory)


def prune_snapshots(store_dir: Path, slice_digests: set[str], file_digests: set[str]) -> None:
    prepare_store(store_dir)
    for directory, keep in ((SNAPSHOTS, slice_digests), (FILE_SNAPSHOTS, file_digests)):
        for path in (store_dir / directory).iterdir():
            if path.name in keep:
                continue
            mode = path.lstat().st_mode
            if stat.S_ISREG(mode):
                if os.name == "nt":
                    path.chmod(0o600)
                path.unlink()
            elif stat.S_ISLNK(mode):
                path.unlink()


def atomic_write(path: Path, data: bytes, mode: int) -> None:
    temporary = None
    try:
        with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.chmod(temporary, mode)
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            # A read-only temp file cannot be unlinked on Windows.
            if os.name == "nt":
                temporary.chmod(0o600)
            temporary.unlink(missing_ok=True)


def write_snapshot(
    store_dir: Path, sha256: str, data_bytes: bytes, *, directory: str = SNAPSHOTS,
) -> Path:
    if sha256 != sha256_hex(data_bytes):
        raise LockError("Snapshot data does not match its SHA-256")
    path = store_dir / directory / sha256
    try:
        prepare_store(store_dir)
        if directory not in _STORE_SUBDIRS:
            private_directory(path.parent)
        try:
            existing = path.read_bytes()
        except FileNotFoundError:
            atomic_write(path, data_bytes, 0o444)
        else:
            if existing != data_bytes:
                raise LockError(f"Snapshot content does not match its filename: {sha256}")
    except OSError:
        raise LockError(f"Cannot write snapshot {sha256}") from None
    return path


def read_snapshot(path: Path, sha256: str) -> bytes:
    try:
        if path.resolve() != path.absolute() or not path.is_file():
            raise OSError
        data = path.read_bytes()
    except (OSError, RuntimeError):
        raise LockError(f"Cannot read snapshot {sha256}") from None
    if sha256_hex(data) != sha256:
        raise LockError(f"Snapshot content does not match SHA-256: {sha256}")
    return data


def quarantine(store_dir: Path, entry_id: str, data_bytes: bytes) -> Path:
    name = re.sub(r"[^A-Za-z0-9._-]", "_", entry_id)
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
    path = store_dir / "quarantine" / f"{timestamp}-{name}"
    try:
        prepare_store(store_dir)
        atomic_write(path, data_bytes, 0o600)
    except OSError:
        raise LockError("Cannot write quarantine copy") from None
    return path


@contextmanager
def writer_lock(lock_path: Path) -> Iterator[None]:
    """Serialize lockfile updates, with OS-managed release after an interruption."""
    private_directory(lock_path.parent)
    path = lock_path.with_name(f".{lock_path.name}.write-lock")
    with path.open("a+b") as stream:
        if os.name == "nt":
            import msvcrt

            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(stream, fcntl.LOCK_EX)
        yield
