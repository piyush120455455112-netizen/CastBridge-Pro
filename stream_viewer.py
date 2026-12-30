"""
CastBridge Pro — Async WebSocket Viewer Client (stream_viewer.py)

Connects to any CastBridge Pro Host over local Wi-Fi/hotspot with:
- HMAC-SHA256 challenge-response PIN handshake (no raw PIN on the wire)
- Manual approval waiting state ("Waiting for host approval...")
- Live binary JPEG frame decoding with FPS, Latency (ms), and Bitrate (KB/s) telemetry
- Glowing Laser Pointer & Highlighter drawing annotation sender
- Remote Slide/Media control trigger sender (respects Host opt-in permission)
- Two-way clipboard sync and 4 MB chunked LAN file upload/download
- 1-tap Screenshot capture (JPEG) and FFmpeg-free .avi stream recording
- Exponential backoff auto-reconnect on transient Wi-Fi drops
"""

from __future__ import annotations

import asyncio
import json
import struct
import time
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlparse

import aiohttp

from bridge_transfer import (
    BridgeTransferManager,
    ClipboardEntry,
    TransferProgress,
    get_app_storage_dir,
)
from session_guard import compute_pin_proof
from stream_host import FRAME_HEADER_FMT, FRAME_HEADER_SIZE, FRAME_MAGIC, MJPEGAviRecorder


def normalize_server_url(raw: str, default_port: int = 8765) -> tuple[str, str]:
    """
    Convert user input like '192.168.1.5', '192.168.1.5:8765', or 'http://host:8765'
    into (http_base_url, ws_url).
    """
    value = (raw or "").strip().rstrip("/")
    if not value:
        raise ValueError("Please enter the Host IP or URL.")

    if "://" not in value:
        value = f"http://{value}"

    parsed = urlparse(value)
    scheme = (parsed.scheme or "http").lower()
    host = parsed.hostname or ""
    if not host:
        raise ValueError("Invalid Host IP or URL.")

    if scheme in ("ws", "wss"):
        http_scheme = "https" if scheme == "wss" else "http"
        ws_scheme = scheme
    else:
        http_scheme = "https" if scheme == "https" else "http"
        ws_scheme = "wss" if http_scheme == "https" else "ws"

    port = parsed.port
    if port is None and scheme in ("http", "ws"):
        port = default_port
    host_fmt = f"[{host}]" if ":" in host else host
    netloc = f"{host_fmt}:{port}" if port is not None else host_fmt

    http_base = f"{http_scheme}://{netloc}"
    ws_url = f"{ws_scheme}://{netloc}/ws"
    return http_base, ws_url


def unpack_video_frame(payload: bytes) -> tuple[int, int, int, bytes]:
    """Parse CastBridge's 12-byte CBFP header (or pass through raw JPEG bytes)."""
    if len(payload) > FRAME_HEADER_SIZE and payload[:4] == FRAME_MAGIC:
        _, seq, w, h = struct.unpack(FRAME_HEADER_FMT, payload[:FRAME_HEADER_SIZE])
        return seq, w, h, payload[FRAME_HEADER_SIZE:]
    return 0, 0, 0, payload


class CastBridgeViewer:
    """Async WebSocket stream receiver & interactive remote control client."""

    def __init__(self, transfer: Optional[BridgeTransferManager] = None) -> None:
        self.transfer = transfer or BridgeTransferManager()
        self.recorder = MJPEGAviRecorder()

        self.http_base_url: str = ""
        self.ws_url: str = ""
        self.token: str = ""
        self.session_id: str = ""
        self.device_name: str = "Desktop Viewer"
        self.status: str = "disconnected"  # disconnected | connecting | pending | connected | reconnecting | error
        self.allow_remote_control: bool = False
        self.host_blackout: bool = False
        self.auto_reconnect: bool = True

        # Telemetry
        self.fps: float = 0.0
        self.latency_ms: float = 0.0
        self.bitrate_kbps: float = 0.0
        self.frame_width: int = 0
        self.frame_height: int = 0
        self.latest_jpeg: Optional[bytes] = None
        self.last_error: str = ""

        # Async internals
        self._ws: Optional[aiohttp.ClientWebSocketResponse] = None
        self._http_session: Optional[aiohttp.ClientSession] = None
        self._run_task: Optional[asyncio.Task] = None
        self._stop_flag: bool = False
        self._pin: str = ""
        self._device_type_hint: str = "Desktop"
        self._last_laser_sent: float = 0.0
        self._last_frame_ui_push: float = 0.0

        # UI callbacks
        self.on_frame: Optional[Callable[[bytes, int, int], Any]] = None
        self.on_status: Optional[Callable[[str, str], Any]] = None
        self.on_state: Optional[Callable[[dict[str, Any]], Any]] = None
        self.on_telemetry: Optional[Callable[[dict[str, Any]], Any]] = None
        self.on_clipboard: Optional[Callable[[ClipboardEntry], Any]] = None
        self.on_files: Optional[Callable[[list[dict[str, Any]]], Any]] = None
        self.on_control_result: Optional[Callable[[bool, str], Any]] = None

    @property
    def is_connected(self) -> bool:
        return self.status == "connected" and self._ws is not None and not self._ws.closed

    def _set_status(self, status: str, detail: str = "") -> None:
        self.status = status
        if detail and status == "error":
            self.last_error = detail
        if self.on_status:
            try:
                self.on_status(status, detail)
            except Exception:
                pass

    async def start(
        self,
        host: str,
        pin: str,
        device_name: str = "CastBridge Viewer",
        device_type_hint: str = "Desktop",
    ) -> None:
        """Start connecting to the Host stream (runs reconnect loop in background)."""
        await self.disconnect()

        http_base, ws_url = normalize_server_url(host)
        clean_pin = (pin or "").strip()
        if not (len(clean_pin) == 4 and clean_pin.isdigit()):
            raise ValueError("PIN must be exactly 4 digits.")

        self.http_base_url = http_base
        self.ws_url = ws_url
        self._pin = clean_pin
        self.device_name = (device_name or "CastBridge Viewer").strip()[:40]
        self._device_type_hint = device_type_hint
        self._stop_flag = False
        self.last_error = ""

        self._run_task = asyncio.create_task(self._connection_loop())

    async def disconnect(self) -> None:
        """Cleanly stop stream reception and cancel auto-reconnect."""
        self._stop_flag = True
        if self.recorder.is_recording:
            self.recorder.stop()

        if self._ws is not None and not self._ws.closed:
            try:
                await self._ws.close()
            except Exception:
                pass
        self._ws = None

        if self._run_task is not None:
            self._run_task.cancel()
            try:
                await self._run_task
            except asyncio.CancelledError:
                pass
            self._run_task = None

        if self._http_session is not None and not self._http_session.closed:
            await self._http_session.close()
        self._http_session = None

        self.token = ""
        self.session_id = ""
        self.fps = 0.0
        self.bitrate_kbps = 0.0
        self.latency_ms = 0.0
        self.allow_remote_control = False
        self.host_blackout = False
        self._set_status("disconnected", "Disconnected.")

    async def _connection_loop(self) -> None:
        backoff = 1.0
        timeout = aiohttp.ClientTimeout(total=None, sock_connect=8, sock_read=30)

        try:
            async with aiohttp.ClientSession(timeout=timeout) as session:
                self._http_session = session
                while not self._stop_flag:
                    self._set_status("connecting" if backoff <= 1.0 else "reconnecting", f"Connecting to {self.http_base_url}...")
                    fatal_auth_error = False
                    ping_task: Optional[asyncio.Task] = None

                    try:
                        async with session.ws_connect(self.ws_url, heartbeat=25.0, max_msg_size=16 * 1024 * 1024) as ws:
                            self._ws = ws
                            frames_win = 0
                            bytes_win = 0
                            win_start = time.monotonic()

                            async def _heartbeat() -> None:
                                while not self._stop_flag and not ws.closed:
                                    await asyncio.sleep(1.0)
                                    if self.status == "connected" and not ws.closed:
                                        try:
                                            await ws.send_json({"type": "ping", "ts": time.monotonic()})
                                            await ws.send_json(
                                                {
                                                    "type": "telemetry",
                                                    "latency_ms": round(self.latency_ms, 1),
                                                    "fps": round(self.fps, 1),
                                                    "bitrate_kbps": round(self.bitrate_kbps, 1),
                                                }
                                            )
                                        except Exception:
                                            break

                            async for msg in ws:
                                if self._stop_flag:
                                    break
                                if msg.type == aiohttp.WSMsgType.BINARY:
                                    data = msg.data
                                    bytes_win += len(data)
                                    frames_win += 1
                                    _, w, h, jpeg_bytes = unpack_video_frame(data)
                                    self.latest_jpeg = jpeg_bytes
                                    if w > 0 and h > 0:
                                        self.frame_width, self.frame_height = w, h

                                    if self.recorder.is_recording:
                                        await asyncio.to_thread(self.recorder.write_jpeg, jpeg_bytes)

                                    now = time.monotonic()
                                    if self.on_frame and (now - self._last_frame_ui_push >= 0.03):
                                        self._last_frame_ui_push = now
                                        try:
                                            self.on_frame(jpeg_bytes, self.frame_width, self.frame_height)
                                        except Exception:
                                            pass

                                    elapsed = now - win_start
                                    if elapsed >= 0.75:
                                        self.fps = frames_win / elapsed
                                        self.bitrate_kbps = (bytes_win / 1024.0) / elapsed
                                        frames_win = 0
                                        bytes_win = 0
                                        win_start = now
                                        if self.on_telemetry:
                                            self.on_telemetry(self.get_telemetry())

                                elif msg.type == aiohttp.WSMsgType.TEXT:
                                    stop_reason = await self._handle_server_json(ws, msg.data)
                                    if stop_reason == "fatal":
                                        fatal_auth_error = True
                                        break
                                    if stop_reason == "auth_ok":
                                        backoff = 1.0
                                        if ping_task is None:
                                            ping_task = asyncio.create_task(_heartbeat())
                                elif msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.ERROR):
                                    break

                            if ping_task is not None:
                                ping_task.cancel()
                                try:
                                    await ping_task
                                except asyncio.CancelledError:
                                    pass
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        if self._stop_flag:
                            break
                        self.last_error = str(exc)
                        self._set_status("reconnecting" if self.auto_reconnect else "error", f"Connection lost: {exc}")
                    finally:
                        self._ws = None
                        if ping_task is not None and not ping_task.done():
                            ping_task.cancel()

                    if self._stop_flag or fatal_auth_error or not self.auto_reconnect:
                        if fatal_auth_error:
                            self._stop_flag = True
                        break

                    self._set_status("reconnecting", f"Reconnecting in {backoff:.0f}s...")
                    await asyncio.sleep(backoff)
                    backoff = min(10.0, backoff * 1.8)
        except asyncio.CancelledError:
            pass
        finally:
            self._http_session = None

    async def _handle_server_json(self, ws: aiohttp.ClientWebSocketResponse, raw: str) -> str:
        try:
            msg = json.loads(raw)
        except Exception:
            return ""
        mtype = msg.get("type")

        if mtype == "auth_challenge":
            nonce = str(msg.get("nonce") or "")
            proof = compute_pin_proof(self._pin, nonce)
            await ws.send_json(
                {
                    "type": "auth",
                    "nonce": nonce,
                    "pin_proof": proof,
                    "device_type": self._device_type_hint,
                    "device_name": self.device_name,
                }
            )
            return ""

        if mtype == "auth_pending":
            self._set_status("pending", str(msg.get("message") or "Waiting for host approval..."))
            return ""

        if mtype == "auth_ok":
            self.session_id = str(msg.get("session_id") or "")
            self.token = str(msg.get("token") or "")
            self.host_blackout = bool(msg.get("blackout", False))
            self.allow_remote_control = bool(msg.get("allow_remote_control", False))
            self._set_status("connected", f"Connected to {self.http_base_url}")
            await ws.send_json({"type": "request_files"})
            if self.on_state:
                self.on_state(msg)
            return "auth_ok"

        if mtype in ("auth_error", "kicked"):
            err_msg = str(msg.get("message") or "Disconnected by host.")
            self.last_error = err_msg
            self.token = ""
            self._set_status("error", err_msg)
            return "fatal"

        if mtype == "pong":
            sent_ts = float(msg.get("ts") or 0)
            if sent_ts > 0:
                self.latency_ms = max(0.0, (time.monotonic() - sent_ts) * 1000.0)
                if self.on_telemetry:
                    self.on_telemetry(self.get_telemetry())
            return ""

        if mtype == "stream_state":
            self.host_blackout = bool(msg.get("blackout", self.host_blackout))
            self.allow_remote_control = bool(msg.get("allow_remote_control", self.allow_remote_control))
            if self.on_state:
                self.on_state(msg)
            return ""

        if mtype == "clipboard_sync":
            entry = self.transfer.record_clipboard(
                str(msg.get("text") or ""),
                sender_id=str(msg.get("sender_id") or "host"),
                sender_name=str(msg.get("sender_name") or "Host"),
                direction="received",
            )
            if entry is not None and self.on_clipboard:
                self.on_clipboard(entry)
            return ""

        if mtype == "file_list":
            files = msg.get("files") or []
            self.transfer.replace_offered_files(files)
            if self.on_files:
                self.on_files(files)
            return ""

        if mtype == "file_offered":
            fmeta = msg.get("file") or {}
            if fmeta:
                self.transfer.register_offered_file(fmeta)
                await ws.send_json({"type": "request_files"})
            return ""

        if mtype == "control_result":
            if self.on_control_result:
                self.on_control_result(bool(msg.get("ok")), str(msg.get("message") or ""))
            return ""

        return ""

    def get_telemetry(self) -> dict[str, Any]:
        return {
            "fps": self.fps,
            "latency_ms": self.latency_ms,
            "bitrate_kbps": self.bitrate_kbps,
            "width": self.frame_width,
            "height": self.frame_height,
            "blackout": self.host_blackout,
            "allow_remote_control": self.allow_remote_control,
        }

    # --- Outgoing commands ---

    async def _send_json(self, payload: dict[str, Any]) -> bool:
        ws = self._ws
        if ws is None or ws.closed or self.status != "connected":
            return False
        try:
            await ws.send_json(payload)
            return True
        except Exception:
            return False

    async def send_laser(self, x: float, y: float, color: str = "red", active: bool = True) -> None:
        now = time.monotonic()
        if active and (now - self._last_laser_sent) < 0.025:
            return
        self._last_laser_sent = now
        await self._send_json({"type": "laser", "x": x, "y": y, "color": color, "active": active})

    async def send_draw_start(self, stroke_id: str, x: float, y: float, color: str = "cyan", size: int = 5) -> None:
        await self._send_json(
            {"type": "draw_start", "stroke_id": stroke_id, "x": x, "y": y, "color": color, "size": size}
        )

    async def send_draw_point(self, stroke_id: str, x: float, y: float) -> None:
        await self._send_json({"type": "draw_point", "stroke_id": stroke_id, "x": x, "y": y})

    async def send_draw_end(self, stroke_id: str) -> None:
        await self._send_json({"type": "draw_end", "stroke_id": stroke_id})

    async def send_clear_annotations(self) -> None:
        await self._send_json({"type": "clear_annotations"})

    async def send_remote_control(self, action: str) -> bool:
        return await self._send_json({"type": "remote_control", "action": action})

    async def send_clipboard(self, text: str) -> bool:
        entry = self.transfer.record_clipboard(text, sender_id="viewer", sender_name=self.device_name, direction="sent")
        if entry is None:
            return False
        return await self._send_json({"type": "clipboard_push", "text": entry.text})

    async def refresh_files(self) -> bool:
        return await self._send_json({"type": "request_files"})

    async def upload_file(
        self, file_path: str | Path, progress_cb: Optional[Callable[[TransferProgress], Any]] = None
    ) -> dict[str, Any]:
        if not self.token or not self.http_base_url:
            raise RuntimeError("Connect to a Host before uploading files.")
        return await self.transfer.upload_file_to_host(
            self.http_base_url, self.token, file_path, sender_name=self.device_name, progress_cb=progress_cb
        )

    async def download_file(
        self,
        file_id: str,
        file_name: str,
        dest_dir: Optional[Path] = None,
        progress_cb: Optional[Callable[[TransferProgress], Any]] = None,
    ) -> Path:
        if not self.token or not self.http_base_url:
            raise RuntimeError("Connect to a Host before downloading files.")
        return await self.transfer.download_file_from_host(
            self.http_base_url, self.token, file_id, file_name, dest_dir=dest_dir, progress_cb=progress_cb
        )

    # --- Local Screenshot & Recording ---

    def save_screenshot(self, dest_path: Optional[Path] = None) -> Optional[Path]:
        if not self.latest_jpeg:
            return None
        if dest_path is None:
            shot_dir = get_app_storage_dir("Screenshots")
            stamp = time.strftime("%Y%m%d_%H%M%S")
            dest_path = shot_dir / f"castbridge_{stamp}.jpg"
        else:
            dest_path = Path(dest_path)
            dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(self.latest_jpeg)
        return dest_path

    def start_recording(self, output_path: Optional[Path] = None) -> Path:
        return self.recorder.start(output_path=output_path, fps=max(10.0, self.fps or 15.0), prefix="viewer_cast")

    def stop_recording(self) -> Optional[Path]:
        return self.recorder.stop()
