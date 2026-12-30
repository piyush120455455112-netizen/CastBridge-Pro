"""
CastBridge Pro — Two-Way Clipboard Sync & 4 MB Chunked LAN File Drop (bridge_transfer.py)

Provides:
- Safe cross-platform storage path resolution (Desktop + Android + Web fallback)
- Live two-way clipboard history with echo/loop deduplication
- 4 MB chunked streaming file & APK transfers over local Wi-Fi HTTP (minimal RAM usage)
- Strict filename sanitization, path-traversal prevention, and atomic .part -> final writes
- Progress tracking for smooth UI ProgressBar updates
"""

from __future__ import annotations

import hashlib
import mimetypes
import os
import re
import secrets
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Optional
from urllib.parse import quote

import aiohttp

CHUNK_SIZE = 4 * 1024 * 1024  # 4 MB streaming chunks
MAX_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024  # 2 GB safety cap for local LAN drops

# Ensure Android APK packages get a proper MIME type across platforms.
mimetypes.add_type("application/vnd.android.package-archive", ".apk")

_INVALID_FILENAME_RE = re.compile(r'[\x00-\x1f<>:"/\\|?*]+')


def get_app_storage_dir(subdir: str = "") -> Path:
    """Resolve a writable cross-platform CastBridge Pro storage directory."""
    candidates: list[Path] = []
    env_custom = os.environ.get("CASTBRIDGE_STORAGE_DIR")
    env_flet = os.environ.get("FLET_APP_STORAGE_DATA")
    if env_custom:
        candidates.append(Path(env_custom))
    if env_flet:
        candidates.append(Path(env_flet) / "CastBridgePro")
    candidates.append(Path.home() / "CastBridgePro")
    candidates.append(Path(tempfile.gettempdir()) / "CastBridgePro")

    for base in candidates:
        target = base / subdir if subdir else base
        try:
            target.mkdir(parents=True, exist_ok=True)
            probe = target / ".write_probe"
            probe.write_bytes(b"ok")
            probe.unlink(missing_ok=True)
            return target
        except OSError:
            continue

    fallback = Path(tempfile.gettempdir())
    if subdir:
        fallback = fallback / subdir
        fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def format_bytes(num_bytes: float) -> str:
    """Format a byte count into a concise human-readable string."""
    value = float(max(0.0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return f"{value:.0f} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} TB"


def sanitize_filename(raw_name: str) -> str:
    """Strip directory traversal components and unsafe characters from filenames."""
    base = os.path.basename((raw_name or "").replace("\\", "/")).strip()
    base = _INVALID_FILENAME_RE.sub("_", base)
    base = base.strip(" .")
    if not base or base in (".", ".."):
        return f"drop_{int(time.time())}.bin"
    # Keep stem + extension within 160 characters for cross-FS safety.
    if len(base) > 160:
        stem, ext = os.path.splitext(base)
        ext = ext[:20]
        base = f"{stem[:160 - len(ext)]}{ext}"
    return base


def unique_dest_path(directory: Path, filename: str) -> Path:
    """Return a non-colliding file path inside directory."""
    safe = sanitize_filename(filename)
    candidate = directory / safe
    if not candidate.exists():
        return candidate
    stem = candidate.stem
    suffix = candidate.suffix
    counter = 1
    while True:
        nxt = directory / f"{stem}_{counter}{suffix}"
        if not nxt.exists():
            return nxt
        counter += 1


def guess_mime_type(filename: str) -> str:
    if filename.lower().endswith(".apk"):
        return "application/vnd.android.package-archive"
    mime, _ = mimetypes.guess_type(filename)
    return mime or "application/octet-stream"


@dataclass
class ClipboardEntry:
    entry_id: str
    text: str
    sender_id: str
    sender_name: str
    direction: str  # "local" | "sent" | "received"
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "text": self.text,
            "sender_id": self.sender_id,
            "sender_name": self.sender_name,
            "direction": self.direction,
            "timestamp": self.timestamp,
        }


@dataclass
class SharedFile:
    file_id: str
    name: str
    size: int
    path: Optional[Path]
    mime_type: str
    sha256_short: str = ""
    sender_name: str = "Host"
    direction: str = "shared"  # "shared" | "received" | "offered"
    created_at: float = field(default_factory=time.time)
    download_url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_id": self.file_id,
            "name": self.name,
            "size": self.size,
            "mime_type": self.mime_type,
            "sha256_short": self.sha256_short,
            "sender_name": self.sender_name,
            "direction": self.direction,
            "created_at": self.created_at,
            "download_url": self.download_url or f"/api/files/{self.file_id}/download",
        }


@dataclass
class TransferProgress:
    transfer_id: str
    file_name: str
    direction: str  # "upload" | "download"
    total_bytes: int
    transferred_bytes: int = 0
    speed_bps: float = 0.0
    status: str = "active"  # "active" | "done" | "error" | "cancelled"
    peer_name: str = ""
    error: str = ""
    saved_path: str = ""
    started_at: float = field(default_factory=time.time)

    @property
    def fraction(self) -> float:
        if self.total_bytes <= 0:
            return 0.0
        return min(1.0, max(0.0, self.transferred_bytes / self.total_bytes))


class BridgeTransferManager:
    """
    Coordinates clipboard sync history, shared/received file catalog,
    and 4 MB chunked streaming uploads & downloads.
    """

    MAX_CLIPBOARD_HISTORY = 30
    MAX_TRANSFERS = 20

    def __init__(self, storage_dir: Optional[Path] = None) -> None:
        self._lock = threading.RLock()
        self.storage_dir: Path = storage_dir or get_app_storage_dir("Transfers")
        self.storage_dir.mkdir(parents=True, exist_ok=True)

        self._clipboard_history: list[ClipboardEntry] = []
        self._files: dict[str, SharedFile] = {}
        self._transfers: dict[str, TransferProgress] = {}

        self._change_listeners: list[Callable[[], Any]] = []
        self._progress_listeners: list[Callable[[TransferProgress], Any]] = []

    def add_change_listener(self, cb: Callable[[], Any]) -> None:
        with self._lock:
            if cb not in self._change_listeners:
                self._change_listeners.append(cb)

    def add_progress_listener(self, cb: Callable[[TransferProgress], Any]) -> None:
        with self._lock:
            if cb not in self._progress_listeners:
                self._progress_listeners.append(cb)

    def _emit_change(self) -> None:
        with self._lock:
            listeners = list(self._change_listeners)
        for cb in listeners:
            try:
                cb()
            except Exception:
                pass

    def _emit_progress(self, prog: TransferProgress) -> None:
        with self._lock:
            listeners = list(self._progress_listeners)
        for cb in listeners:
            try:
                cb(prog)
            except Exception:
                pass

    # --- Clipboard Sync ---

    def record_clipboard(
        self,
        text: str,
        sender_id: str,
        sender_name: str,
        direction: str = "received",
    ) -> Optional[ClipboardEntry]:
        cleaned = text if isinstance(text, str) else str(text)
        if not cleaned or not cleaned.strip():
            return None
        # Limit single clipboard push to 512 KB to protect memory.
        if len(cleaned) > 512 * 1024:
            cleaned = cleaned[: 512 * 1024]

        now = time.time()
        with self._lock:
            if self._clipboard_history:
                latest = self._clipboard_history[0]
                if latest.text == cleaned and latest.sender_id == sender_id and (now - latest.timestamp) < 2.0:
                    return None
            entry = ClipboardEntry(
                entry_id=secrets.token_hex(6),
                text=cleaned,
                sender_id=sender_id,
                sender_name=sender_name or "Peer",
                direction=direction,
                timestamp=now,
            )
            self._clipboard_history.insert(0, entry)
            if len(self._clipboard_history) > self.MAX_CLIPBOARD_HISTORY:
                self._clipboard_history = self._clipboard_history[: self.MAX_CLIPBOARD_HISTORY]

        self._emit_change()
        return entry

    def list_clipboard(self) -> list[ClipboardEntry]:
        with self._lock:
            return list(self._clipboard_history)

    def latest_clipboard(self) -> Optional[ClipboardEntry]:
        with self._lock:
            return self._clipboard_history[0] if self._clipboard_history else None

    def clear_clipboard_history(self) -> None:
        with self._lock:
            self._clipboard_history.clear()
        self._emit_change()

    # --- File Catalog ---

    def register_shared_file(
        self,
        file_path: str | Path,
        sender_name: str = "Host",
        direction: str = "shared",
        precomputed_sha256_short: str = "",
    ) -> SharedFile:
        path = Path(file_path).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"File not found: {path}")

        size = path.stat().st_size
        sha_short = precomputed_sha256_short
        if not sha_short and size <= 128 * 1024 * 1024:
            # Quick digest for small/medium drops without stalling huge videos.
            h = hashlib.sha256()
            with path.open("rb") as fh:
                while True:
                    chunk = fh.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    h.update(chunk)
            sha_short = h.hexdigest()[:12]

        file_id = secrets.token_hex(8)
        entry = SharedFile(
            file_id=file_id,
            name=sanitize_filename(path.name),
            size=size,
            path=path,
            mime_type=guess_mime_type(path.name),
            sha256_short=sha_short,
            sender_name=sender_name,
            direction=direction,
            download_url=f"/api/files/{file_id}/download",
        )
        with self._lock:
            self._files[file_id] = entry
        self._emit_change()
        return entry

    def register_offered_file(self, meta: dict[str, Any]) -> SharedFile:
        """Record a remote file metadata offer received by a viewer."""
        file_id = str(meta.get("file_id") or secrets.token_hex(8))
        name = sanitize_filename(str(meta.get("name") or "file.bin"))
        entry = SharedFile(
            file_id=file_id,
            name=name,
            size=int(meta.get("size") or 0),
            path=None,
            mime_type=str(meta.get("mime_type") or guess_mime_type(name)),
            sha256_short=str(meta.get("sha256_short") or ""),
            sender_name=str(meta.get("sender_name") or "Host"),
            direction="offered",
            created_at=float(meta.get("created_at") or time.time()),
            download_url=str(meta.get("download_url") or f"/api/files/{file_id}/download"),
        )
        with self._lock:
            existing = self._files.get(file_id)
            if existing is not None and existing.path is not None:
                entry.path = existing.path
                entry.direction = existing.direction
            self._files[file_id] = entry
        self._emit_change()
        return entry

    def replace_offered_files(self, metas: list[dict[str, Any]]) -> None:
        with self._lock:
            local_kept = {fid: f for fid, f in self._files.items() if f.path is not None}
            new_map: dict[str, SharedFile] = dict(local_kept)
            for meta in metas:
                fid = str(meta.get("file_id") or "")
                if not fid:
                    continue
                if fid in new_map:
                    continue
                name = sanitize_filename(str(meta.get("name") or "file.bin"))
                new_map[fid] = SharedFile(
                    file_id=fid,
                    name=name,
                    size=int(meta.get("size") or 0),
                    path=None,
                    mime_type=str(meta.get("mime_type") or guess_mime_type(name)),
                    sha256_short=str(meta.get("sha256_short") or ""),
                    sender_name=str(meta.get("sender_name") or "Host"),
                    direction="offered",
                    created_at=float(meta.get("created_at") or time.time()),
                    download_url=str(meta.get("download_url") or f"/api/files/{fid}/download"),
                )
            self._files = new_map
        self._emit_change()

    def get_file(self, file_id: str) -> Optional[SharedFile]:
        with self._lock:
            return self._files.get(file_id)

    def list_files(self) -> list[SharedFile]:
        with self._lock:
            return sorted(self._files.values(), key=lambda f: f.created_at, reverse=True)

    def remove_file(self, file_id: str) -> None:
        with self._lock:
            self._files.pop(file_id, None)
        self._emit_change()

    # --- Transfer Progress Tracking ---

    def _prune_transfers(self) -> None:
        if len(self._transfers) <= self.MAX_TRANSFERS:
            return
        ordered = sorted(self._transfers.values(), key=lambda t: t.started_at)
        for item in ordered[: len(self._transfers) - self.MAX_TRANSFERS]:
            if item.status != "active":
                self._transfers.pop(item.transfer_id, None)

    def start_transfer(
        self,
        file_name: str,
        direction: str,
        total_bytes: int,
        peer_name: str = "",
        transfer_id: Optional[str] = None,
    ) -> TransferProgress:
        tid = transfer_id or secrets.token_hex(6)
        prog = TransferProgress(
            transfer_id=tid,
            file_name=sanitize_filename(file_name),
            direction=direction,
            total_bytes=max(0, int(total_bytes)),
            peer_name=peer_name,
        )
        with self._lock:
            self._transfers[tid] = prog
            self._prune_transfers()
        self._emit_progress(prog)
        return prog

    def update_transfer(self, transfer_id: str, transferred_bytes: int, total_bytes: Optional[int] = None) -> None:
        with self._lock:
            prog = self._transfers.get(transfer_id)
            if prog is None:
                return
            prog.transferred_bytes = max(0, int(transferred_bytes))
            if total_bytes is not None and total_bytes > 0:
                prog.total_bytes = int(total_bytes)
            elapsed = max(0.001, time.time() - prog.started_at)
            prog.speed_bps = prog.transferred_bytes / elapsed
        self._emit_progress(prog)

    def finish_transfer(self, transfer_id: str, saved_path: Optional[Path] = None) -> None:
        with self._lock:
            prog = self._transfers.get(transfer_id)
            if prog is None:
                return
            if prog.total_bytes == 0:
                prog.total_bytes = prog.transferred_bytes
            else:
                prog.transferred_bytes = max(prog.transferred_bytes, prog.total_bytes)
            elapsed = max(0.001, time.time() - prog.started_at)
            prog.speed_bps = prog.transferred_bytes / elapsed
            prog.status = "done"
            if saved_path is not None:
                prog.saved_path = str(saved_path)
        self._emit_progress(prog)
        self._emit_change()

    def fail_transfer(self, transfer_id: str, error: str) -> None:
        with self._lock:
            prog = self._transfers.get(transfer_id)
            if prog is None:
                return
            prog.status = "error"
            prog.error = error
        self._emit_progress(prog)

    def list_transfers(self) -> list[TransferProgress]:
        with self._lock:
            return sorted(self._transfers.values(), key=lambda t: t.started_at, reverse=True)

    # --- 4 MB Chunked Streaming Helpers ---

    async def save_stream_to_file(
        self,
        chunk_iter: AsyncIterator[bytes],
        filename: str,
        total_bytes: int = 0,
        sender_name: str = "Peer",
        dest_dir: Optional[Path] = None,
        direction: str = "received",
        progress_cb: Optional[Callable[[TransferProgress], Any]] = None,
        max_bytes: int = MAX_UPLOAD_BYTES,
    ) -> SharedFile:
        """
        Stream incoming chunks directly to disk via a temporary .part file
        and atomically rename on completion. Uses minimal memory even for GB files.
        """
        target_dir = dest_dir or self.storage_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        final_path = unique_dest_path(target_dir, filename)
        part_path = final_path.with_name(f".{final_path.name}.{secrets.token_hex(4)}.part")

        prog = self.start_transfer(final_path.name, "download", total_bytes, peer_name=sender_name)
        hasher = hashlib.sha256()
        written = 0
        last_notify = 0.0

        try:
            with part_path.open("wb") as fh:
                async for chunk in chunk_iter:
                    if not chunk:
                        continue
                    written += len(chunk)
                    if written > max_bytes:
                        raise ValueError(f"File exceeds max allowed size ({format_bytes(max_bytes)}).")
                    fh.write(chunk)
                    hasher.update(chunk)
                    now = time.monotonic()
                    if now - last_notify >= 0.08 or (total_bytes > 0 and written >= total_bytes):
                        self.update_transfer(prog.transfer_id, written, total_bytes or written)
                        if progress_cb:
                            progress_cb(prog)
                        last_notify = now

            os.replace(part_path, final_path)
            sha_short = hasher.hexdigest()[:12]
            shared = self.register_shared_file(
                final_path,
                sender_name=sender_name,
                direction=direction,
                precomputed_sha256_short=sha_short,
            )
            self.finish_transfer(prog.transfer_id, saved_path=final_path)
            if progress_cb:
                progress_cb(prog)
            return shared
        except Exception as exc:
            self.fail_transfer(prog.transfer_id, str(exc))
            if progress_cb:
                progress_cb(prog)
            try:
                part_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    async def upload_file_to_host(
        self,
        base_url: str,
        token: str,
        file_path: str | Path,
        sender_name: str = "Viewer",
        progress_cb: Optional[Callable[[TransferProgress], Any]] = None,
    ) -> dict[str, Any]:
        """Stream a local file to the host using 4 MB chunks over HTTP POST."""
        path = Path(file_path).resolve()
        if not path.is_file():
            raise FileNotFoundError(f"File not found: {path}")

        total_bytes = path.stat().st_size
        safe_name = sanitize_filename(path.name)
        prog = self.start_transfer(safe_name, "upload", total_bytes, peer_name="Host")

        async def _file_chunk_generator() -> AsyncIterator[bytes]:
            sent = 0
            last_notify = 0.0
            with path.open("rb") as fh:
                while True:
                    chunk = fh.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    sent += len(chunk)
                    now = time.monotonic()
                    if now - last_notify >= 0.08 or sent >= total_bytes:
                        self.update_transfer(prog.transfer_id, sent, total_bytes)
                        if progress_cb:
                            progress_cb(prog)
                        last_notify = now
                    yield chunk

        url = (
            f"{base_url.rstrip('/')}/api/files/upload"
            f"?name={quote(safe_name)}&size={total_bytes}&sender={quote(sender_name)}"
        )
        headers = {
            "X-CastBridge-Token": token,
            "Content-Type": "application/octet-stream",
            "Content-Length": str(total_bytes),
        }
        timeout = aiohttp.ClientTimeout(total=None, sock_connect=10, sock_read=120)

        try:
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.post(url, data=_file_chunk_generator(), headers=headers) as resp:
                    payload = await resp.json(content_type=None)
                    if resp.status >= 400:
                        msg = payload.get("error", f"Upload failed (HTTP {resp.status})")
                        raise RuntimeError(msg)
            self.finish_transfer(prog.transfer_id, saved_path=path)
            if progress_cb:
                progress_cb(prog)
            return payload
        except Exception as exc:
            self.fail_transfer(prog.transfer_id, str(exc))
            if progress_cb:
                progress_cb(prog)
            raise

    async def download_file_from_host(
        self,
        base_url: str,
        token: str,
        file_id: str,
        file_name: str,
        dest_dir: Optional[Path] = None,
        progress_cb: Optional[Callable[[TransferProgress], Any]] = None,
    ) -> Path:
        """Stream a shared file from the host to disk using 4 MB chunks."""
        url = f"{base_url.rstrip('/')}/api/files/{quote(file_id)}/download"
        headers = {"X-CastBridge-Token": token}
        timeout = aiohttp.ClientTimeout(total=None, sock_connect=10, sock_read=120)

        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(url, headers=headers) as resp:
                if resp.status >= 400:
                    text = await resp.text()
                    raise RuntimeError(f"Download failed (HTTP {resp.status}): {text[:160]}")
                total = int(resp.headers.get("Content-Length") or 0)

                async def _chunks() -> AsyncIterator[bytes]:
                    async for chunk in resp.content.iter_chunked(CHUNK_SIZE):
                        yield chunk

                shared = await self.save_stream_to_file(
                    _chunks(),
                    filename=file_name,
                    total_bytes=total,
                    sender_name="Host",
                    dest_dir=dest_dir,
                    direction="received",
                    progress_cb=progress_cb,
                )
                assert shared.path is not None
                return shared.path
