"""File storage helpers: safe names, streamed writes with hashing, integrity checks."""
import hashlib
import re
import shutil
import unicodedata
import uuid
from pathlib import Path
from typing import BinaryIO

CHUNK = 64 * 1024


class UploadTooLarge(Exception):
    pass


def sanitize_filename(name: str | None) -> str:
    """Strip any path components and unsafe characters (prevents path traversal)."""
    name = unicodedata.normalize("NFKC", name or "")
    name = name.replace("\\", "/").split("/")[-1]          # drop directories
    name = re.sub(r"[^\w.\- ()\[\]]", "_", name).strip(" .")  # whitelist characters
    return (name or "unnamed")[:200]


def save_stream(stream: BinaryIO, directory: Path, max_bytes: int) -> dict:
    """Write an upload to `directory` under a random name, hashing as we go."""
    directory.mkdir(parents=True, exist_ok=True)
    stored_name = uuid.uuid4().hex
    path = directory / stored_name
    h = hashlib.sha256()
    size = 0
    try:
        with open(path, "wb") as fh:
            while chunk := stream.read(CHUNK):
                size += len(chunk)
                if size > max_bytes:
                    raise UploadTooLarge(f"file exceeds {max_bytes} bytes")
                fh.write(chunk)
                h.update(chunk)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return {"stored_name": stored_name, "path": path, "sha256": h.hexdigest(), "size": size}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


def move_to(path: Path, directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    dest = directory / path.name
    shutil.move(str(path), dest)
    return dest
