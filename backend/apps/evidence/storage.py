"""Evidence file storage: stream to quarantine while hashing, validate, then move into place read-only.

The file is read exactly once on the way in. Nothing here trusts the client: the
filename is never used as a path, the format comes from magic bytes, and the size limit
is enforced on bytes actually received, not on the Content-Length header.
"""

import hashlib
import os
import uuid
from dataclasses import dataclass
from pathlib import Path

from django.conf import settings

CHUNK_SIZE = 1024 * 1024

# Capture-file magic numbers (first four bytes).
_MAGIC = {
    b"\xd4\xc3\xb2\xa1": "pcap",  # little-endian, microsecond
    b"\xa1\xb2\xc3\xd4": "pcap",  # big-endian, microsecond
    b"\x4d\x3c\xb2\xa1": "pcap",  # little-endian, nanosecond
    b"\xa1\xb2\x3c\x4d": "pcap",  # big-endian, nanosecond
    b"\x0a\x0d\x0d\x0a": "pcapng",  # section header block
}


class UploadRejected(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def detect_format(head: bytes) -> str | None:
    return _MAGIC.get(bytes(head[:4]))


def evidence_root() -> Path:
    return Path(settings.EVIDENCE_ROOT)


def _quarantine_dir() -> Path:
    path = evidence_root() / ".quarantine"
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


@dataclass
class ReceivedFile:
    path: Path
    size: int
    md5: str
    sha1: str
    sha256: str
    file_format: str

    @property
    def hashes(self) -> dict:
        return {"md5": self.md5, "sha1": self.sha1, "sha256": self.sha256}


def receive_stream(stream, *, max_bytes: int, declared_length: int | None = None) -> ReceivedFile:
    """Copy ``stream`` into quarantine, hashing as it goes. Deletes the partial file on any failure."""
    if declared_length is not None and declared_length > max_bytes:
        raise UploadRejected(f"File exceeds the {max_bytes} byte limit.", 413)
    tmp = _quarantine_dir() / f"{uuid.uuid4().hex}.part"
    md5, sha1, sha256 = hashlib.md5(usedforsecurity=False), hashlib.sha1(usedforsecurity=False), hashlib.sha256()
    size = 0
    head = b""
    try:
        with open(tmp, "xb") as fh:
            while True:
                chunk = stream.read(CHUNK_SIZE)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise UploadRejected(f"File exceeds the {max_bytes} byte limit.", 413)
                if len(head) < 4:
                    head += chunk[: 4 - len(head)]
                    if len(head) == 4 and detect_format(head) is None:
                        raise UploadRejected("Not a PCAP or PCAPNG file (unrecognised magic bytes).", 415)
                fh.write(chunk)
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
            fh.flush()
            os.fsync(fh.fileno())
        if size == 0:
            raise UploadRejected("The uploaded file is empty.")
        file_format = detect_format(head)
        if file_format is None:
            raise UploadRejected("Not a PCAP or PCAPNG file (file too short).", 415)
        if declared_length is not None and size != declared_length:
            raise UploadRejected("Upload incomplete: received fewer bytes than declared.")
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return ReceivedFile(tmp, size, md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest(), file_format)


def commit(received: ReceivedFile, evidence_id: uuid.UUID) -> str:
    """Move a received file to its permanent, read-only location. Returns the path relative to the root."""
    relative = Path(received.sha256[:2]) / f"{evidence_id}.{received.file_format}"
    dest = evidence_root() / relative
    dest.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    os.replace(received.path, dest)  # same filesystem: atomic
    os.chmod(dest, 0o440)
    dir_fd = os.open(dest.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    return str(relative)


def discard(received: ReceivedFile) -> None:
    received.path.unlink(missing_ok=True)


def remove_committed(relative: str) -> None:
    """Only used to roll back a commit whose database transaction failed."""
    (evidence_root() / relative).unlink(missing_ok=True)


def hash_file(path: Path) -> dict:
    md5, sha1, sha256 = hashlib.md5(usedforsecurity=False), hashlib.sha1(usedforsecurity=False), hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        while chunk := fh.read(CHUNK_SIZE):
            size += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest(), "size_bytes": size}


def sanitize_filename(name: str | None) -> str:
    name = os.path.basename((name or "").replace("\\", "/")).strip()
    name = "".join(ch for ch in name if ch.isprintable() and ch not in '"<>|')
    return name[:255] or "capture.pcap"
