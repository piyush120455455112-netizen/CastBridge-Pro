"""
CastBridge Pro — Multi-Monitor Capture, Annotation Compositor, MJPEG Recorder,
Remote Presentation Dispatch & Embedded aiohttp HTTP/WebSocket Server (stream_host.py)

Zero-internet local Wi-Fi/hotspot streaming engine supporting:
- Multi-monitor & custom region desktop capture via mss + Pillow
- Automatic Android / headless / demo interactive Whiteboard & Telemetry canvas fallback
- Adaptive resolution (1080p/720p/480p), FPS (15/30/60), JPEG quality (40-90%)
- Auto-Bandwidth Throttle when any viewer's RTT latency exceeds 150 ms
- Live glowing Laser Pointer & Highlighter Strokes composited directly onto frames
- Privacy Blackout / Pause Screen banner
- Pure-Python RIFF MJPEG .avi session recorder (zero FFmpeg required)
- Opt-in cross-platform Remote Slide & Media key dispatch
- Zero-install responsive HTML5 Canvas + WebSocket Web Viewer served at http://<IP>:8765/
  with pure-JS HMAC-SHA256 challenge-response PIN auth (works on HTTP LAN without crypto.subtle)
"""

from __future__ import annotations

import asyncio
import ctypes
import io
import json
import math
import os
import platform
import shutil
import struct
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import quote

from aiohttp import WSMsgType, web
from PIL import Image, ImageDraw, ImageFont

from bridge_transfer import (
    CHUNK_SIZE,
    BridgeTransferManager,
    ClipboardEntry,
    SharedFile,
    format_bytes,
    get_app_storage_dir,
    sanitize_filename,
)
from session_guard import (
    ApprovalRequest,
    ClientSession,
    SessionGuard,
    detect_device_type,
    detect_lan_ip,
)

# Check whether we are running on mobile OS (mss is desktop-only).
_IS_MOBILE = (
    sys.platform == "android"
    or "ANDROID_ARGUMENT" in os.environ
    or "ANDROID_ROOT" in os.environ
    or sys.platform == "ios"
)

MSS_AVAILABLE = False
if not _IS_MOBILE:
    try:
        import mss  # type: ignore

        MSS_AVAILABLE = True
    except Exception:
        MSS_AVAILABLE = False

FRAME_MAGIC = b"CBFP"  # 4-byte magic + uint32 seq + uint16 width + uint16 height = 12 bytes
FRAME_HEADER_FMT = "!4sIHH"
FRAME_HEADER_SIZE = struct.calcsize(FRAME_HEADER_FMT)

RESOLUTION_PRESETS: dict[str, tuple[int, int]] = {
    "1080p": (1920, 1080),
    "720p": (1280, 720),
    "480p": (854, 480),
}
RESOLUTION_ORDER = ["1080p", "720p", "480p"]
FPS_OPTIONS = [15, 30, 60]

ANNOTATION_COLORS: dict[str, tuple[int, int, int]] = {
    "red": (255, 51, 85),
    "cyan": (0, 229, 255),
    "amber": (245, 158, 11),
}

LASER_TTL_SECONDS = 1.4
STROKE_TTL_SECONDS = 9.0


def pack_video_frame(seq: int, width: int, height: int, jpeg_bytes: bytes) -> bytes:
    """Wrap JPEG bytes with CastBridge's lightweight 12-byte frame header."""
    header = struct.pack(
        FRAME_HEADER_FMT,
        FRAME_MAGIC,
        seq & 0xFFFFFFFF,
        min(65535, max(0, int(width))),
        min(65535, max(0, int(height))),
    )
    return header + jpeg_bytes


def _load_font(size: int, bold: bool = False) -> ImageFont.ImageFont:
    """Load a crisp TrueType font if available, else Pillow's default font."""
    candidates = (
        [
            "DejaVuSans-Bold.ttf",
            "arialbd.ttf",
            "SegoeUI-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
        ]
        if bold
        else [
            "DejaVuSans.ttf",
            "arial.ttf",
            "SegoeUI.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/System/Library/Fonts/Supplemental/Arial.ttf",
        ]
    )
    for name in candidates:
        try:
            return ImageFont.truetype(name, size)
        except Exception:
            continue
    return ImageFont.load_default()


# ---------------------------------------------------------------------------
# Pure-Python RIFF MJPEG .avi Session Recorder (zero FFmpeg required)
# ---------------------------------------------------------------------------


class MJPEGAviRecorder:
    """
    Lightweight pure-Python RIFF MJPEG AVI writer.
    Produces standard .avi files playable in VLC, Windows Media Player, and ffplay
    with zero external binaries. Locks frame dimensions to the first captured frame
    and automatically letterboxes subsequent frames if the resolution changes live.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._fh: Optional[io.BufferedRandom] = None
        self._output_path: Optional[Path] = None
        self._width: int = 0
        self._height: int = 0
        self._target_fps: float = 15.0
        self._frame_count: int = 0
        self._bytes_written: int = 0
        self._started_at: float = 0.0
        self._movi_list_size_pos: int = 0
        self._riff_size_pos: int = 0
        self._avih_us_per_frame_pos: int = 0
        self._avih_total_frames_pos: int = 0
        self._strh_rate_pos: int = 0
        self._strh_length_pos: int = 0
        self._movi_start_pos: int = 0
        self._index_entries: list[tuple[int, int]] = []  # (offset_from_movi_fourcc, length)

    @property
    def is_recording(self) -> bool:
        with self._lock:
            return self._fh is not None

    @property
    def output_path(self) -> Optional[Path]:
        with self._lock:
            return self._output_path

    @property
    def frame_count(self) -> int:
        with self._lock:
            return self._frame_count

    @property
    def bytes_written(self) -> int:
        with self._lock:
            return self._bytes_written

    @property
    def duration_s(self) -> float:
        with self._lock:
            if self._fh is None or self._started_at <= 0:
                return 0.0
            return max(0.0, time.monotonic() - self._started_at)

    def _write_headers(self, fh: io.BufferedRandom, width: int, height: int, fps: float) -> None:
        us_per_frame = int(round(1_000_000 / max(1.0, fps)))
        rate = int(round(max(1.0, fps) * 1000))
        scale = 1000
        image_size = width * height * 3

        fh.write(b"RIFF")
        self._riff_size_pos = fh.tell()
        fh.write(struct.pack("<I", 0))
        fh.write(b"AVI ")

        # Build strh (56 bytes AVIStreamHeader) and strf (40 bytes BITMAPINFOHEADER)
        strh = struct.pack(
            "<4s4sIHHIIIIIIII4h",
            b"vids",
            b"MJPG",
            0,  # dwFlags
            0,  # wPriority
            0,  # wLanguage
            0,  # dwInitialFrames
            scale,  # dwScale
            rate,  # dwRate
            0,  # dwStart
            0,  # dwLength (patched)
            image_size,  # dwSuggestedBufferSize
            0xFFFFFFFF,  # dwQuality
            0,  # dwSampleSize
            0,
            0,
            width,
            height,
        )
        strf = struct.pack(
            "<IIIHHIIIIII",
            40,  # biSize
            width,  # biWidth
            height,  # biHeight
            1,  # biPlanes
            24,  # biBitCount
            int.from_bytes(b"MJPG", "little"),  # biCompression
            image_size,  # biSizeImage
            0,  # biXPelsPerMeter
            0,  # biYPelsPerMeter
            0,  # biClrUsed
            0,  # biClrImportant
        )

        strl_payload_len = 4 + (8 + len(strh)) + (8 + len(strf))
        avih_len = 56
        hdrl_payload_len = 4 + (8 + avih_len) + (8 + strl_payload_len)

        fh.write(b"LIST")
        fh.write(struct.pack("<I", hdrl_payload_len))
        fh.write(b"hdrl")

        fh.write(b"avih")
        fh.write(struct.pack("<I", avih_len))
        self._avih_us_per_frame_pos = fh.tell()
        avih_base = fh.tell()
        self._avih_total_frames_pos = avih_base + 16
        avih = struct.pack(
            "<IIIIIIIIIIIIII",
            us_per_frame,  # dwMicroSecPerFrame
            width * height * 3 * max(1, int(fps)),  # dwMaxBytesPerSec
            0,  # dwPaddingGranularity
            0x10,  # dwFlags (AVIF_HASINDEX)
            0,  # dwTotalFrames (patched)
            0,  # dwInitialFrames
            1,  # dwStreams
            image_size,  # dwSuggestedBufferSize
            width,  # dwWidth
            height,  # dwHeight
            0,
            0,
            0,
            0,
        )
        fh.write(avih)

        fh.write(b"LIST")
        fh.write(struct.pack("<I", strl_payload_len))
        fh.write(b"strl")

        fh.write(b"strh")
        fh.write(struct.pack("<I", len(strh)))
        strh_base = fh.tell()
        self._strh_rate_pos = strh_base + 24
        self._strh_length_pos = strh_base + 32
        fh.write(strh)

        fh.write(b"strf")
        fh.write(struct.pack("<I", len(strf)))
        fh.write(strf)

        # Start movi LIST
        fh.write(b"LIST")
        self._movi_list_size_pos = fh.tell()
        fh.write(struct.pack("<I", 0))
        self._movi_start_pos = fh.tell()
        fh.write(b"movi")

    def start(self, output_path: Optional[Path] = None, fps: float = 15.0, prefix: str = "castbridge") -> Path:
        with self._lock:
            if self._fh is not None:
                return self._output_path  # type: ignore[return-value]
            if output_path is None:
                rec_dir = get_app_storage_dir("Recordings")
                stamp = time.strftime("%Y%m%d_%H%M%S")
                output_path = rec_dir / f"{prefix}_{stamp}.avi"
            else:
                output_path = Path(output_path)
                output_path.parent.mkdir(parents=True, exist_ok=True)

            fh = output_path.open("w+b")
            self._fh = fh
            self._output_path = output_path
            self._width = 0
            self._height = 0
            self._target_fps = max(1.0, float(fps))
            self._frame_count = 0
            self._bytes_written = 0
            self._started_at = time.monotonic()
            self._index_entries = []
            return output_path

    def write_jpeg(self, jpeg_bytes: bytes) -> bool:
        if not jpeg_bytes:
            return False
        with self._lock:
            if self._fh is None:
                return False
            fh = self._fh

            # Decode header lazily to determine dimensions (only re-encode if changed).
            try:
                with Image.open(io.BytesIO(jpeg_bytes)) as im:
                    w, h = im.size
                    if self._width == 0 or self._height == 0:
                        self._width, self._height = w, h
                        self._write_headers(fh, w, h, self._target_fps)
                    elif (w, h) != (self._width, self._height):
                        # Fit resized frame cleanly onto locked canvas size.
                        canvas = Image.new("RGB", (self._width, self._height), (11, 17, 32))
                        rgb = im.convert("RGB")
                        rgb.thumbnail((self._width, self._height), Image.Resampling.BILINEAR)
                        ox = (self._width - rgb.width) // 2
                        oy = (self._height - rgb.height) // 2
                        canvas.paste(rgb, (ox, oy))
                        buf = io.BytesIO()
                        canvas.save(buf, format="JPEG", quality=75)
                        jpeg_bytes = buf.getvalue()
            except Exception:
                return False

            chunk_pos = fh.tell()
            offset_rel = chunk_pos - self._movi_start_pos
            data_len = len(jpeg_bytes)
            fh.write(b"00dc")
            fh.write(struct.pack("<I", data_len))
            fh.write(jpeg_bytes)
            if data_len & 1:
                fh.write(b"\x00")
            self._index_entries.append((offset_rel, data_len))
            self._frame_count += 1
            self._bytes_written = fh.tell()
            return True

    def stop(self) -> Optional[Path]:
        with self._lock:
            fh = self._fh
            path = self._output_path
            if fh is None:
                return None
            self._fh = None

            try:
                if self._frame_count > 0 and self._width > 0:
                    movi_end = fh.tell()
                    movi_size = movi_end - self._movi_start_pos

                    # Write idx1 index table
                    fh.write(b"idx1")
                    fh.write(struct.pack("<I", len(self._index_entries) * 16))
                    for rel_offset, data_len in self._index_entries:
                        fh.write(struct.pack("<4sIII", b"00dc", 0x10, rel_offset, data_len))

                    file_end = fh.tell()
                    elapsed = max(0.1, time.monotonic() - self._started_at)
                    actual_fps = max(1.0, min(60.0, self._frame_count / elapsed))
                    us_per_frame = int(round(1_000_000 / actual_fps))
                    rate = int(round(actual_fps * 1000))

                    # Patch RIFF, movi, avih, and strh sizes/timings
                    fh.seek(self._riff_size_pos)
                    fh.write(struct.pack("<I", file_end - 8))
                    fh.seek(self._movi_list_size_pos)
                    fh.write(struct.pack("<I", movi_size))
                    fh.seek(self._avih_us_per_frame_pos)
                    fh.write(struct.pack("<I", us_per_frame))
                    fh.seek(self._avih_total_frames_pos)
                    fh.write(struct.pack("<I", self._frame_count))
                    fh.seek(self._strh_rate_pos)
                    fh.write(struct.pack("<I", rate))
                    fh.seek(self._strh_length_pos)
                    fh.write(struct.pack("<I", self._frame_count))
                    self._bytes_written = file_end
                fh.flush()
            finally:
                fh.close()

            if self._frame_count == 0 and path is not None:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
                return None
            return path


# ---------------------------------------------------------------------------
# Live Laser Pointer & Highlighter Annotation Compositor
# ---------------------------------------------------------------------------


@dataclass
class _LaserPoint:
    x: float
    y: float
    color: str
    updated_at: float
    trail: deque = field(default_factory=lambda: deque(maxlen=8))


@dataclass
class _Stroke:
    stroke_id: str
    client_id: str
    color: str
    size: int
    points: list[tuple[float, float]] = field(default_factory=list)
    updated_at: float = field(default_factory=time.time)
    ended: bool = False


class AnnotationState:
    """Thread-safe normalized [0,1] laser pointer & highlighter annotation engine."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._lasers: dict[str, _LaserPoint] = {}
        self._strokes: list[_Stroke] = []
        self._stroke_index: dict[tuple[str, str], _Stroke] = {}

    @staticmethod
    def _clamp(v: Any) -> float:
        try:
            f = float(v)
        except (TypeError, ValueError):
            return 0.5
        return min(1.0, max(0.0, f))

    def update_laser(self, client_id: str, x: float, y: float, color: str = "red", active: bool = True) -> None:
        now = time.time()
        with self._lock:
            if not active:
                self._lasers.pop(client_id, None)
                return
            cx, cy = self._clamp(x), self._clamp(y)
            col = color if color in ANNOTATION_COLORS else "red"
            existing = self._lasers.get(client_id)
            if existing is None:
                pt = _LaserPoint(x=cx, y=cy, color=col, updated_at=now)
                pt.trail.append((cx, cy, now))
                self._lasers[client_id] = pt
            else:
                existing.x = cx
                existing.y = cy
                existing.color = col
                existing.updated_at = now
                existing.trail.append((cx, cy, now))

    def start_stroke(
        self, client_id: str, stroke_id: str, x: float, y: float, color: str = "cyan", size: int = 5
    ) -> None:
        now = time.time()
        cx, cy = self._clamp(x), self._clamp(y)
        col = color if color in ANNOTATION_COLORS else "cyan"
        sz = max(2, min(18, int(size or 5)))
        with self._lock:
            key = (client_id, stroke_id)
            stroke = _Stroke(
                stroke_id=stroke_id,
                client_id=client_id,
                color=col,
                size=sz,
                points=[(cx, cy)],
                updated_at=now,
            )
            self._strokes.append(stroke)
            self._stroke_index[key] = stroke
            # Keep memory bounded
            if len(self._strokes) > 120:
                removed = self._strokes.pop(0)
                self._stroke_index.pop((removed.client_id, removed.stroke_id), None)

    def add_stroke_point(self, client_id: str, stroke_id: str, x: float, y: float) -> None:
        now = time.time()
        cx, cy = self._clamp(x), self._clamp(y)
        with self._lock:
            stroke = self._stroke_index.get((client_id, stroke_id))
            if stroke is None:
                return
            if len(stroke.points) < 400:
                stroke.points.append((cx, cy))
            stroke.updated_at = now

    def end_stroke(self, client_id: str, stroke_id: str) -> None:
        with self._lock:
            stroke = self._stroke_index.pop((client_id, stroke_id), None)
            if stroke is not None:
                stroke.ended = True
                stroke.updated_at = time.time()

    def clear_all(self) -> None:
        with self._lock:
            self._lasers.clear()
            self._strokes.clear()
            self._stroke_index.clear()

    def has_active(self) -> bool:
        self._prune()
        with self._lock:
            return bool(self._lasers or self._strokes)

    def _prune(self) -> None:
        now = time.time()
        with self._lock:
            dead_lasers = [cid for cid, pt in self._lasers.items() if now - pt.updated_at > LASER_TTL_SECONDS]
            for cid in dead_lasers:
                self._lasers.pop(cid, None)

            kept: list[_Stroke] = []
            for st in self._strokes:
                if now - st.updated_at <= STROKE_TTL_SECONDS:
                    kept.append(st)
                else:
                    self._stroke_index.pop((st.client_id, st.stroke_id), None)
            self._strokes = kept

    def composite_onto(self, image: Image.Image) -> Image.Image:
        """Render active highlighter strokes & glowing laser pointers onto an RGB frame."""
        self._prune()
        now = time.time()
        with self._lock:
            if not self._lasers and not self._strokes:
                return image
            lasers = list(self._lasers.values())
            strokes = list(self._strokes)

        w, h = image.size
        base = image.convert("RGBA")
        overlay = Image.new("RGBA", (w, h), (0, 0, 0, 0))
        draw = ImageDraw.Draw(overlay)
        scale = max(0.6, min(2.0, w / 1280.0))

        # 1. Highlighter strokes (fade gently during last 2 seconds)
        for st in strokes:
            age = now - st.updated_at
            fade = 1.0 if age < (STROKE_TTL_SECONDS - 2.0) else max(0.0, (STROKE_TTL_SECONDS - age) / 2.0)
            rgb = ANNOTATION_COLORS.get(st.color, (0, 229, 255))
            alpha = int(165 * fade)
            if alpha <= 0 or not st.points:
                continue
            pts = [(px * w, py * h) for px, py in st.points]
            width_px = max(2, int(st.size * scale * 1.6))
            if len(pts) == 1:
                x0, y0 = pts[0]
                r = width_px / 2
                draw.ellipse((x0 - r, y0 - r, x0 + r, y0 + r), fill=(*rgb, alpha))
            else:
                # Outer soft glow
                draw.line(pts, fill=(*rgb, int(alpha * 0.4)), width=int(width_px * 2.0), joint="curve")
                # Core highlighter stroke
                draw.line(pts, fill=(*rgb, alpha), width=width_px, joint="curve")

        # 2. Glowing laser pointers with short fading tail
        for lp in lasers:
            rgb = ANNOTATION_COLORS.get(lp.color, (255, 51, 85))
            age = now - lp.updated_at
            fade = max(0.0, 1.0 - (age / LASER_TTL_SECONDS) ** 2)
            # Trail
            trail_pts = [(tx * w, ty * h, ts) for tx, ty, ts in lp.trail if now - ts < 0.45]
            for i in range(1, len(trail_pts)):
                x1, y1, _ = trail_pts[i - 1]
                x2, y2, _ = trail_pts[i]
                t_alpha = int(120 * fade * (i / len(trail_pts)))
                draw.line([(x1, y1), (x2, y2)], fill=(*rgb, t_alpha), width=max(2, int(6 * scale)))

            cx, cy = lp.x * w, lp.y * h
            for radius, alpha_mul in ((24, 0.22), (14, 0.48), (7, 0.95)):
                r = radius * scale
                draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=(*rgb, int(255 * alpha_mul * fade)))
            core = 3.5 * scale
            draw.ellipse((cx - core, cy - core, cx + core, cy + core), fill=(255, 255, 255, int(255 * fade)))

        return Image.alpha_composite(base, overlay).convert("RGB")


# ---------------------------------------------------------------------------
# Cross-Platform Safe Remote Presentation & Media Input Dispatch
# ---------------------------------------------------------------------------

_REMOTE_ACTION_LABELS = {
    "next_slide": "Next Slide (Right Arrow)",
    "prev_slide": "Previous Slide (Left Arrow)",
    "play_pause": "Play / Pause (Space)",
    "volume_up": "Volume Up",
    "volume_down": "Volume Down",
}


def _send_windows_vk(vk_code: int) -> tuple[bool, str]:
    """Dispatch a single virtual key press + release via Win32 SendInput."""
    user32 = ctypes.windll.user32  # type: ignore[attr-defined]
    INPUT_KEYBOARD = 1
    KEYEVENTF_KEYUP = 0x0002

    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [
            ("wVk", ctypes.c_ushort),
            ("wScan", ctypes.c_ushort),
            ("dwFlags", ctypes.c_ulong),
            ("time", ctypes.c_ulong),
            ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong)),
        ]

    class _INPUT_UNION(ctypes.Union):
        _fields_ = [("ki", KEYBDINPUT)]

    class INPUT(ctypes.Structure):
        _fields_ = [("type", ctypes.c_ulong), ("u", _INPUT_UNION)]

    extra = ctypes.c_ulong(0)
    down = INPUT(type=INPUT_KEYBOARD, u=_INPUT_UNION(ki=KEYBDINPUT(vk_code, 0, 0, 0, ctypes.pointer(extra))))
    up = INPUT(
        type=INPUT_KEYBOARD,
        u=_INPUT_UNION(ki=KEYBDINPUT(vk_code, 0, KEYEVENTF_KEYUP, 0, ctypes.pointer(extra))),
    )
    sent = user32.SendInput(2, ctypes.byref((INPUT * 2)(down, up)), ctypes.sizeof(INPUT))
    if sent != 2:
        return False, "Windows rejected input (target window may be elevated)."
    return True, "OK"


def dispatch_remote_action(action: str) -> tuple[bool, str]:
    """
    Safely trigger a presentation slide or media key on the Host PC.
    Gracefully falls back if OS permissions are restricted or running on Android.
    """
    action = (action or "").strip().lower()
    if action not in _REMOTE_ACTION_LABELS:
        return False, f"Unknown remote action: {action}"

    if _IS_MOBILE:
        return False, "Remote keyboard control is not available on mobile hosts."

    sysname = platform.system()
    try:
        if sysname == "Windows":
            vk_map = {
                "next_slide": 0x27,  # VK_RIGHT
                "prev_slide": 0x25,  # VK_LEFT
                "play_pause": 0x20,  # VK_SPACE
                "volume_up": 0xAF,  # VK_VOLUME_UP
                "volume_down": 0xAE,  # VK_VOLUME_DOWN
            }
            ok, msg = _send_windows_vk(vk_map[action])
            return ok, _REMOTE_ACTION_LABELS[action] if ok else msg

        if sysname == "Darwin":
            script_map = {
                "next_slide": 'tell application "System Events" to key code 124',
                "prev_slide": 'tell application "System Events" to key code 123',
                "play_pause": 'tell application "System Events" to key code 49',
                "volume_up": "set volume output volume (min 100, (output volume of (get volume settings)) + 6)",
                "volume_down": "set volume output volume (max 0, (output volume of (get volume settings)) - 6)",
            }
            if action in ("volume_up", "volume_down"):
                delta = "+ 6" if action == "volume_up" else "- 6"
                script = (
                    "set v to output volume of (get volume settings)\n"
                    f"set nv to v {delta}\n"
                    "if nv > 100 then set nv to 100\n"
                    "if nv < 0 then set nv to 0\n"
                    "set volume output volume nv"
                )
            else:
                script = script_map[action]
            res = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=3)
            if res.returncode != 0:
                return False, "Grant Accessibility permission to Terminal/Python in macOS Settings."
            return True, _REMOTE_ACTION_LABELS[action]

        if sysname == "Linux":
            if action in ("volume_up", "volume_down"):
                if shutil.which("pactl"):
                    delta = "+5%" if action == "volume_up" else "-5%"
                    res = subprocess.run(
                        ["pactl", "set-sink-volume", "@DEFAULT_SINK@", delta],
                        capture_output=True,
                        timeout=3,
                    )
                    if res.returncode == 0:
                        return True, _REMOTE_ACTION_LABELS[action]
                if shutil.which("amixer"):
                    delta = "5%+" if action == "volume_up" else "5%-"
                    res = subprocess.run(
                        ["amixer", "-q", "sset", "Master", delta],
                        capture_output=True,
                        timeout=3,
                    )
                    if res.returncode == 0:
                        return True, _REMOTE_ACTION_LABELS[action]
            key_map = {
                "next_slide": "Right",
                "prev_slide": "Left",
                "play_pause": "space",
                "volume_up": "XF86AudioRaiseVolume",
                "volume_down": "XF86AudioLowerVolume",
            }
            if shutil.which("xdotool"):
                res = subprocess.run(
                    ["xdotool", "key", key_map[action]],
                    capture_output=True,
                    timeout=3,
                )
                if res.returncode == 0:
                    return True, _REMOTE_ACTION_LABELS[action]
            return False, "Install xdotool (X11) or pactl on Linux to enable remote input."

        return False, f"Remote input unsupported on {sysname}."
    except Exception as exc:
        return False, f"Remote input unavailable: {exc}"


# ---------------------------------------------------------------------------
# Interactive Whiteboard / Telemetry Canvas & Privacy Blackout Banner
# ---------------------------------------------------------------------------


class WhiteboardCanvasRenderer:
    """
    Smooth dark cyber-studio broadcast canvas used on Android (no mss)
    and whenever Demo/Whiteboard mode is selected or desktop capture fails.
    """

    def __init__(self) -> None:
        self._font_title = _load_font(40, bold=True)
        self._font_sub = _load_font(20, bold=False)
        self._font_metric = _load_font(34, bold=True)
        self._font_label = _load_font(16, bold=True)
        self._font_small = _load_font(15, bold=False)
        self._fps_history: deque[float] = deque([28.0] * 48, maxlen=48)
        self._base_bg: Optional[Image.Image] = None

    def _get_base(self, width: int = 1280, height: int = 720) -> Image.Image:
        if self._base_bg is not None and self._base_bg.size == (width, height):
            return self._base_bg.copy()
        img = Image.new("RGB", (width, height), (11, 17, 32))
        d = ImageDraw.Draw(img)
        # Subtle cyber grid
        for x in range(0, width, 40):
            col = (24, 38, 66) if x % 160 == 0 else (16, 26, 46)
            d.line([(x, 0), (x, height)], fill=col, width=1)
        for y in range(0, height, 40):
            col = (24, 38, 66) if y % 160 == 0 else (16, 26, 46)
            d.line([(0, y), (width, y)], fill=col, width=1)
        # Glowing frame border
        d.rounded_rectangle((28, 28, width - 28, height - 28), radius=20, outline=(0, 180, 216), width=2)
        self._base_bg = img
        return img.copy()

    def render(
        self,
        room_code: str,
        lan_url: str,
        viewers: int,
        fps: float,
        latency_ms: float,
        note: str = "Interactive Whiteboard & Telemetry Canvas",
    ) -> Image.Image:
        self._fps_history.append(max(0.0, fps))
        w, h = 1280, 720
        img = self._get_base(w, h)
        d = ImageDraw.Draw(img)
        t = time.monotonic()

        # Pulsing live badge
        pulse = 0.5 + 0.5 * math.sin(t * 4.0)
        dot_r = 7 + int(pulse * 3)
        d.ellipse((62 - dot_r, 68 - dot_r, 62 + dot_r, 68 + dot_r), fill=(16, 185, 129))
        d.text((82, 54), "CASTBRIDGE PRO  •  LIVE WHITEBOARD", fill=(0, 229, 255), font=self._font_label)
        d.text((w - 250, 54), time.strftime("%H:%M:%S"), fill=(148, 163, 184), font=self._font_sub)

        # Header title
        d.text((62, 102), "Wireless Studio Broadcast", fill=(241, 245, 249), font=self._font_title)
        d.text((62, 156), note, fill=(148, 163, 184), font=self._font_sub)

        # 3 Telemetry cards
        cards = [
            ("ROOM CODE", room_code, (0, 229, 255)),
            ("ACTIVE VIEWERS", str(viewers), (16, 185, 129)),
            ("AVG LATENCY", f"{latency_ms:.0f} ms" if latency_ms > 0 else "LAN Ready", (59, 130, 246)),
        ]
        card_w = 365
        for idx, (label, val, accent) in enumerate(cards):
            x0 = 62 + idx * (card_w + 30)
            y0 = 216
            d.rounded_rectangle((x0, y0, x0 + card_w, y0 + 124), radius=16, fill=(17, 26, 46), outline=(30, 47, 80), width=2)
            d.rounded_rectangle((x0, y0, x0 + 8, y0 + 124), radius=4, fill=accent)
            d.text((x0 + 28, y0 + 22), label, fill=(148, 163, 184), font=self._font_label)
            d.text((x0 + 28, y0 + 54), val, fill=(241, 245, 249), font=self._font_metric)

        # Live FPS sparkline area
        sx0, sy0, sx1, sy1 = 62, 376, w - 62, 608
        d.rounded_rectangle((sx0, sy0, sx1, sy1), radius=16, fill=(15, 23, 42), outline=(30, 47, 80), width=2)
        d.text((sx0 + 24, sy0 + 18), f"LIVE FRAME RATE TELEMETRY   ({fps:.1f} FPS)", fill=(148, 163, 184), font=self._font_label)
        d.text(
            (sx0 + 24, sy1 - 36),
            "Tip: Tap or drag anywhere on the Viewer or Host preview to project Laser Pointer & Highlighter strokes.",
            fill=(100, 116, 139),
            font=self._font_small,
        )

        pts = []
        vals = list(self._fps_history)
        plot_x0, plot_x1 = sx0 + 24, sx1 - 24
        plot_y0, plot_y1 = sy0 + 58, sy1 - 52
        for i, v in enumerate(vals):
            px = plot_x0 + (i / max(1, len(vals) - 1)) * (plot_x1 - plot_x0)
            norm = min(1.0, max(0.0, v / 65.0))
            py = plot_y1 - norm * (plot_y1 - plot_y0)
            pts.append((px, py))
        if len(pts) >= 2:
            d.line(pts, fill=(0, 229, 255), width=4)
            # Subtle radar sweep marker
            last_x, last_y = pts[-1]
            d.ellipse((last_x - 6, last_y - 6, last_x + 6, last_y + 6), fill=(16, 185, 129))

        # Footer URL
        d.text((62, h - 68), f"Join on Wi-Fi:  {lan_url}", fill=(0, 229, 255), font=self._font_sub)
        return img


def render_blackout_banner(room_code: str, width: int = 1280, height: int = 720) -> Image.Image:
    """Render a crisp Privacy Blackout / Pause Screen banner."""
    img = Image.new("RGB", (width, height), (9, 13, 24))
    d = ImageDraw.Draw(img)
    cx, cy = width // 2, height // 2

    d.rounded_rectangle((40, 40, width - 40, height - 40), radius=24, outline=(245, 158, 11), width=3)
    # Lock emblem
    d.arc((cx - 34, cy - 122, cx + 34, cy - 52), start=180, end=360, fill=(245, 158, 11), width=8)
    d.rounded_rectangle((cx - 48, cy - 88, cx + 48, cy - 16), radius=14, fill=(30, 41, 59), outline=(245, 158, 11), width=5)
    d.ellipse((cx - 9, cy - 62, cx + 9, cy - 44), fill=(245, 158, 11))
    d.rectangle((cx - 4, cy - 48, cx + 4, cy - 30), fill=(245, 158, 11))

    font_h = _load_font(42, bold=True)
    font_s = _load_font(22, bold=False)
    font_m = _load_font(18, bold=False)

    title = "Host Paused Screen"
    sub = "Privacy Blackout is active — sharing will resume shortly."
    meta = f"CastBridge Pro  •  Room {room_code}  •  {time.strftime('%H:%M:%S')}"

    tb = d.textbbox((0, 0), title, font=font_h)
    d.text((cx - (tb[2] - tb[0]) // 2, cy + 12), title, fill=(248, 250, 252), font=font_h)
    sb = d.textbbox((0, 0), sub, font=font_s)
    d.text((cx - (sb[2] - sb[0]) // 2, cy + 72), sub, fill=(245, 158, 11), font=font_s)
    mb = d.textbbox((0, 0), meta, font=font_m)
    d.text((cx - (mb[2] - mb[0]) // 2, cy + 124), meta, fill=(148, 163, 184), font=font_m)
    return img


# ---------------------------------------------------------------------------
# Multi-Monitor Screen Capture Source
# ---------------------------------------------------------------------------


class MonitorCaptureSource:
    """
    Thread-local mss capture wrapper with monitor enumeration, custom region crop,
    and graceful fallback to Whiteboard / Demo canvas on Android or headless systems.
    """

    WHITEBOARD_ID = -1
    CUSTOM_REGION_ID = -2

    def __init__(self) -> None:
        self._tls = threading.local()
        self.whiteboard = WhiteboardCanvasRenderer()
        self.last_capture_error: str = ""
        self.using_fallback: bool = not MSS_AVAILABLE

    def _get_sct(self) -> Any:
        if not MSS_AVAILABLE:
            return None
        sct = getattr(self._tls, "sct", None)
        if sct is None:
            sct = mss.mss()
            self._tls.sct = sct
        return sct

    def close_thread_local(self) -> None:
        sct = getattr(self._tls, "sct", None)
        if sct is not None:
            try:
                sct.close()
            except Exception:
                pass
            self._tls.sct = None

    def list_monitors(self) -> list[dict[str, Any]]:
        monitors: list[dict[str, Any]] = []
        if MSS_AVAILABLE:
            try:
                with mss.mss() as probe:
                    raw = probe.monitors
                    # raw[0] is virtual "All Monitors", raw[1:] are individual displays
                    for idx in range(1, len(raw)):
                        m = raw[idx]
                        monitors.append(
                            {
                                "id": idx,
                                "label": f"Monitor {idx} ({m['width']}×{m['height']})",
                                "width": int(m["width"]),
                                "height": int(m["height"]),
                                "is_virtual": False,
                                "bbox": dict(m),
                            }
                        )
                    if len(raw) > 2:
                        virt = raw[0]
                        monitors.append(
                            {
                                "id": 0,
                                "label": f"All Monitors ({virt['width']}×{virt['height']})",
                                "width": int(virt["width"]),
                                "height": int(virt["height"]),
                                "is_virtual": True,
                                "bbox": dict(virt),
                            }
                        )
                    elif len(raw) == 1:
                        virt = raw[0]
                        monitors.append(
                            {
                                "id": 0,
                                "label": f"All Monitors ({virt['width']}×{virt['height']})",
                                "width": int(virt["width"]),
                                "height": int(virt["height"]),
                                "is_virtual": True,
                                "bbox": dict(virt),
                            }
                        )
                self.last_capture_error = ""
            except Exception as exc:
                self.last_capture_error = str(exc)

        monitors.append(
            {
                "id": self.WHITEBOARD_ID,
                "label": "Whiteboard / Demo Canvas" + (" (Android Mode)" if _IS_MOBILE else ""),
                "width": 1280,
                "height": 720,
                "is_virtual": False,
                "bbox": {"left": 0, "top": 0, "width": 1280, "height": 720},
            }
        )
        return monitors

    def grab(
        self,
        monitor_id: int,
        custom_region: Optional[dict[str, int]],
        room_code: str,
        lan_url: str,
        viewers: int,
        fps: float,
        latency_ms: float,
    ) -> Image.Image:
        if monitor_id == self.WHITEBOARD_ID or not MSS_AVAILABLE:
            self.using_fallback = True
            note = (
                "Android / Mobile Live Presentation Canvas — draw or laser anywhere"
                if _IS_MOBILE
                else "Interactive Whiteboard & Telemetry Canvas"
            )
            return self.whiteboard.render(room_code, lan_url, viewers, fps, latency_ms, note=note)

        try:
            sct = self._get_sct()
            if monitor_id == self.CUSTOM_REGION_ID and custom_region:
                region = {
                    "left": int(custom_region["left"]),
                    "top": int(custom_region["top"]),
                    "width": max(64, int(custom_region["width"])),
                    "height": max(64, int(custom_region["height"])),
                }
            else:
                idx = monitor_id if 0 <= monitor_id < len(sct.monitors) else (1 if len(sct.monitors) > 1 else 0)
                region = sct.monitors[idx]

            shot = sct.grab(region)
            img = Image.frombytes("RGB", shot.size, shot.bgra, "raw", "BGRX")
            self.using_fallback = False
            self.last_capture_error = ""
            return img
        except Exception as exc:
            self.using_fallback = True
            self.last_capture_error = str(exc)
            return self.whiteboard.render(
                room_code,
                lan_url,
                viewers,
                fps,
                latency_ms,
                note=f"Screen capture unavailable ({str(exc)[:52]}) — showing live canvas",
            )


# ---------------------------------------------------------------------------
# Zero-Install Responsive HTML5 Web Viewer (served at http://<HOST-IP>:8765/)
# ---------------------------------------------------------------------------

HTML5_VIEWER_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>CastBridge Pro — Web Viewer</title>
<style>
  :root{
    --bg:#0B1120;--panel:#111A2E;--panel2:#17233C;--border:#1E2F50;
    --cyan:#00E5FF;--blue:#3B82F6;--green:#10B981;--red:#FF3355;--amber:#F59E0B;
    --text:#F1F5F9;--muted:#94A3B8;
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent;}
  html,body{margin:0;padding:0;height:100%;background:var(--bg);color:var(--text);
    font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;overflow:hidden;}
  button,input{font-family:inherit;}
  .hidden{display:none !important;}
  /* Login overlay */
  #loginScreen{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;
    padding:20px;background:radial-gradient(circle at 30% 20%,#12203b 0%,#0B1120 70%);z-index:50;}
  .card{width:100%;max-width:410px;background:var(--panel);border:1px solid var(--border);
    border-radius:20px;padding:28px;box-shadow:0 24px 64px rgba(0,0,0,.55);}
  .brand{display:flex;align-items:center;gap:12px;margin-bottom:18px;}
  .brandIcon{width:44px;height:44px;border-radius:12px;background:linear-gradient(135deg,var(--cyan),var(--blue));
    display:flex;align-items:center;justify-content:center;font-size:22px;font-weight:900;color:#06101F;}
  h1{margin:0;font-size:20px;letter-spacing:.2px;}
  .sub{color:var(--muted);font-size:13px;margin:2px 0 0;}
  .roomBadge{display:inline-flex;align-items:center;gap:8px;margin:10px 0 18px;padding:8px 14px;
    background:var(--panel2);border:1px solid var(--border);border-radius:12px;font-size:13px;color:var(--cyan);font-weight:600;}
  label{display:block;font-size:12px;color:var(--muted);margin:12px 0 6px;font-weight:600;text-transform:uppercase;letter-spacing:.5px;}
  input[type=text],input[type=password]{width:100%;padding:12px 14px;border-radius:12px;
    border:1px solid var(--border);background:#0D1526;color:var(--text);font-size:16px;outline:none;}
  input:focus{border-color:var(--cyan);}
  #pinInput{font-size:26px;letter-spacing:10px;text-align:center;font-weight:700;}
  .btnPrimary{width:100%;margin-top:18px;padding:13px;border:none;border-radius:12px;
    background:linear-gradient(90deg,var(--cyan),var(--blue));color:#06101F;font-weight:800;
    font-size:15px;cursor:pointer;}
  .btnPrimary:disabled{opacity:.55;cursor:wait;}
  .statusMsg{margin-top:12px;min-height:20px;font-size:13px;text-align:center;color:var(--amber);}
  .statusMsg.err{color:var(--red);}
  /* Main viewer */
  #viewerApp{display:flex;flex-direction:column;height:100%;}
  .topbar{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:8px 12px;
    background:var(--panel);border-bottom:1px solid var(--border);flex-wrap:wrap;}
  .hudGroup{display:flex;align-items:center;gap:8px;flex-wrap:wrap;}
  .pill{padding:4px 10px;border-radius:999px;font-size:11px;font-weight:700;background:var(--panel2);
    border:1px solid var(--border);color:var(--text);white-space:nowrap;}
  .pill.live{color:var(--green);border-color:rgba(16,185,129,.4);}
  .pill.paused{color:var(--amber);border-color:rgba(245,158,11,.45);}
  .pill.warn{color:var(--red);border-color:rgba(255,51,85,.4);}
  .stageWrap{position:relative;flex:1;min-height:0;background:#050912;display:flex;
    align-items:center;justify-content:center;overflow:hidden;touch-action:none;}
  #screenCanvas{max-width:100%;max-height:100%;display:block;cursor:crosshair;touch-action:none;}
  #waitingOverlay{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;
    flex-direction:column;gap:10px;background:rgba(11,17,32,.86);pointer-events:none;font-size:14px;color:var(--muted);}
  .toolbar{display:flex;align-items:center;justify-content:center;gap:6px;padding:8px 10px;
    background:var(--panel);border-top:1px solid var(--border);flex-wrap:wrap;}
  .tbtn{padding:8px 11px;border-radius:10px;border:1px solid var(--border);background:var(--panel2);
    color:var(--text);font-size:12px;font-weight:600;cursor:pointer;display:inline-flex;align-items:center;gap:5px;}
  .tbtn.active{border-color:var(--cyan);color:var(--cyan);background:rgba(0,229,255,.1);}
  .tbtn.red.active{border-color:var(--red);color:var(--red);background:rgba(255,51,85,.12);}
  .tbtn.danger{border-color:rgba(255,51,85,.35);color:#fda4af;}
  .tbtn:disabled{opacity:.38;cursor:not-allowed;}
  .sep{width:1px;height:24px;background:var(--border);margin:0 2px;}
  /* Drawer for Clipboard & File Drop */
  #bridgeDrawer{position:fixed;right:0;top:0;bottom:0;width:min(360px,92vw);background:var(--panel);
    border-left:1px solid var(--border);z-index:40;display:flex;flex-direction:column;
    box-shadow:-12px 0 40px rgba(0,0,0,.5);transform:translateX(100%);transition:transform .2s ease;}
  #bridgeDrawer.open{transform:translateX(0);}
  .drawerHead{padding:14px 16px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;}
  .drawerBody{padding:14px 16px;overflow-y:auto;flex:1;display:flex;flex-direction:column;gap:14px;}
  .dCard{background:var(--panel2);border:1px solid var(--border);border-radius:14px;padding:12px;}
  .dCard h3{margin:0 0 8px;font-size:13px;color:var(--cyan);text-transform:uppercase;letter-spacing:.5px;}
  textarea{width:100%;min-height:76px;border-radius:10px;border:1px solid var(--border);
    background:#0D1526;color:var(--text);padding:10px;font-size:13px;resize:vertical;}
  .row{display:flex;gap:8px;margin-top:8px;flex-wrap:wrap;}
  .fileItem{display:flex;align-items:center;justify-content:space-between;gap:8px;
    padding:8px 10px;border-radius:10px;background:#0D1526;border:1px solid var(--border);margin-top:8px;font-size:12px;}
  .fileName{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1;}
  .progBar{height:6px;border-radius:4px;background:#0D1526;overflow:hidden;margin-top:8px;}
  .progFill{height:100%;background:linear-gradient(90deg,var(--cyan),var(--green));width:0%;}
  .toast{position:fixed;bottom:76px;left:50%;transform:translateX(-50%);background:#1E293B;
    border:1px solid var(--cyan);color:var(--text);padding:8px 16px;border-radius:999px;
    font-size:12px;font-weight:600;z-index:80;pointer-events:none;opacity:0;transition:opacity .2s;}
  .toast.show{opacity:1;}
</style>
</head>
<body>

<div id="loginScreen">
  <div class="card">
    <div class="brand">
      <div class="brandIcon">CB</div>
      <div>
        <h1>CastBridge Pro</h1>
        <p class="sub">Zero-Install Local Wi-Fi Web Viewer</p>
      </div>
    </div>
    <div class="roomBadge">Room <span id="roomCodeText">--- ---</span></div>
    <label for="pinInput">4-Digit Security PIN</label>
    <input id="pinInput" type="password" inputmode="numeric" maxlength="4" placeholder="••••" autocomplete="off">
    <label for="nameInput">Your Device Name</label>
    <input id="nameInput" type="text" maxlength="32" placeholder="Web Viewer">
    <button id="joinBtn" class="btnPrimary">Connect to Stream</button>
    <div id="loginStatus" class="statusMsg"></div>
  </div>
</div>

<div id="viewerApp" class="hidden">
  <div class="topbar">
    <div class="hudGroup">
      <span id="connPill" class="pill live">LIVE</span>
      <span class="pill" id="hudRes">--</span>
      <span class="pill" id="hudFps">0 FPS</span>
      <span class="pill" id="hudLat">-- ms</span>
      <span class="pill" id="hudBr">0 KB/s</span>
    </div>
    <div class="hudGroup">
      <button class="tbtn" id="drawerBtn">Bridge Drop</button>
      <button class="tbtn" id="shotBtn">Screenshot</button>
      <button class="tbtn" id="fsBtn">Full Screen</button>
      <button class="tbtn danger" id="discBtn">Leave</button>
    </div>
  </div>

  <div class="stageWrap" id="stageWrap">
    <canvas id="screenCanvas" width="1280" height="720"></canvas>
    <div id="waitingOverlay">Waiting for host video frames...</div>
  </div>

  <div class="toolbar">
    <button class="tbtn active" id="modeOff">Pointer Off</button>
    <button class="tbtn red" id="modeLaser">Laser</button>
    <button class="tbtn" id="modeDraw">Draw</button>
    <button class="tbtn red active" id="colRed">Red</button>
    <button class="tbtn" id="colCyan">Cyan</button>
    <button class="tbtn" id="clearAnnBtn">Clear</button>
    <div class="sep"></div>
    <button class="tbtn ctrlBtn" data-action="prev_slide" disabled>◀ Prev</button>
    <button class="tbtn ctrlBtn" data-action="play_pause" disabled>⏯ Play</button>
    <button class="tbtn ctrlBtn" data-action="next_slide" disabled>Next ▶</button>
    <button class="tbtn ctrlBtn" data-action="volume_down" disabled>Vol -</button>
    <button class="tbtn ctrlBtn" data-action="volume_up" disabled>Vol +</button>
  </div>
</div>

<div id="bridgeDrawer">
  <div class="drawerHead">
    <strong>Clipboard &amp; File Drop</strong>
    <button class="tbtn" id="closeDrawerBtn">Close</button>
  </div>
  <div class="drawerBody">
    <div class="dCard">
      <h3>Two-Way Clipboard</h3>
      <textarea id="clipText" placeholder="Paste text or link to push to Host..."></textarea>
      <div class="row">
        <button class="tbtn active" id="pushClipBtn">Push to Host</button>
        <button class="tbtn" id="copyClipBtn">Copy Latest</button>
      </div>
      <div id="clipMeta" class="sub" style="margin-top:8px;">No synced clipboard yet.</div>
    </div>
    <div class="dCard">
      <h3>LAN File &amp; APK Drop (4 MB Chunks)</h3>
      <input type="file" id="fileInput" style="width:100%;font-size:12px;color:var(--muted);">
      <div class="row">
        <button class="tbtn active" id="uploadBtn">Send File to Host</button>
        <button class="tbtn" id="refreshFilesBtn">Refresh</button>
      </div>
      <div class="progBar"><div id="uploadFill" class="progFill"></div></div>
      <div id="uploadText" class="sub" style="margin-top:6px;">Idle</div>
      <div id="fileList"></div>
    </div>
  </div>
</div>

<div id="toast" class="toast"></div>

<script>
"use strict";

// --- Pure-JS SHA-256 & HMAC-SHA256 (works on http://<LAN-IP> without crypto.subtle) ---
function sha256Bytes(msgBytes){
  const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  let H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const bitLen=msgBytes.length*8;
  const padLen=((msgBytes.length+9+63)&~63);
  const buf=new Uint8Array(padLen);
  buf.set(msgBytes);
  buf[msgBytes.length]=0x80;
  const dv=new DataView(buf.buffer);
  dv.setUint32(padLen-8,Math.floor(bitLen/4294967296),false);
  dv.setUint32(padLen-4,bitLen>>>0,false);
  const w=new Uint32Array(64);
  const ror=(x,n)=>((x>>>n)|(x<<(32-n)))>>>0;
  for(let i=0;i<padLen;i+=64){
    for(let j=0;j<16;j++) w[j]=dv.getUint32(i+j*4,false);
    for(let j=16;j<64;j++){
      const s0=ror(w[j-15],7)^ror(w[j-15],18)^(w[j-15]>>>3);
      const s1=ror(w[j-2],17)^ror(w[j-2],19)^(w[j-2]>>>10);
      w[j]=(w[j-16]+s0+w[j-7]+s1)>>>0;
    }
    let [a,b,c,d,e,f,g,h]=H;
    for(let j=0;j<64;j++){
      const S1=ror(e,6)^ror(e,11)^ror(e,25);
      const ch=(e&f)^((~e)&g);
      const t1=(h+S1+ch+K[j]+w[j])>>>0;
      const S0=ror(a,2)^ror(a,13)^ror(a,22);
      const maj=(a&b)^(a&c)^(b&c);
      const t2=(S0+maj)>>>0;
      h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;
    }
    H=[(H[0]+a)>>>0,(H[1]+b)>>>0,(H[2]+c)>>>0,(H[3]+d)>>>0,(H[4]+e)>>>0,(H[5]+f)>>>0,(H[6]+g)>>>0,(H[7]+h)>>>0];
  }
  const out=new Uint8Array(32);
  const odv=new DataView(out.buffer);
  for(let i=0;i<8;i++) odv.setUint32(i*4,H[i],false);
  return out;
}
function hmacSha256Hex(keyStr,msgStr){
  const enc=new TextEncoder();
  let key=enc.encode(keyStr);
  const msg=enc.encode(msgStr);
  if(key.length>64) key=sha256Bytes(key);
  const ipad=new Uint8Array(64+msg.length);
  const opad=new Uint8Array(64+32);
  ipad.fill(0x36,0,64);opad.fill(0x5c,0,64);
  for(let i=0;i<key.length;i++){ipad[i]^=key[i];opad[i]^=key[i];}
  ipad.set(msg,64);
  opad.set(sha256Bytes(ipad),64);
  return Array.from(sha256Bytes(opad)).map(b=>b.toString(16).padStart(2,"0")).join("");
}

const el=id=>document.getElementById(id);
const canvas=el("screenCanvas");
const ctx=canvas.getContext("2d");
let ws=null, sessionToken="", savedPin="", userClosed=false, reconnectTimer=null, pingTimer=null;
let annMode="off", annColor="red", drawing=false, strokeId="", lastLaserTs=0;
let frameCount=0, byteCount=0, lastHudTs=performance.now(), lastLatency=0, lastFps=0, lastBr=0;
let decodingFrame=false, pendingFrameBlob=null;

function toast(msg){
  const t=el("toast");t.textContent=msg;t.classList.add("show");
  clearTimeout(toast._t);toast._t=setTimeout(()=>t.classList.remove("show"),2200);
}
function fmtBytes(n){
  if(n<1024) return n+" B";
  if(n<1048576) return (n/1024).toFixed(1)+" KB";
  if(n<1073741824) return (n/1048576).toFixed(1)+" MB";
  return (n/1073741824).toFixed(2)+" GB";
}
function detectHint(){
  const ua=navigator.userAgent.toLowerCase();
  if(ua.includes("android")) return "Android";
  if(ua.includes("iphone")||ua.includes("ipad")) return "iOS";
  return "Web Browser";
}

async function fetchInfo(){
  try{
    const r=await fetch("/api/info");
    if(!r.ok) return;
    const d=await r.json();
    const c=d.room_code||"------";
    el("roomCodeText").textContent=c.length===6 ? c.slice(0,3)+" "+c.slice(3) : c;
    updateControlButtons(!!d.allow_remote_control);
  }catch(_){}
}
fetchInfo();

el("nameInput").value = detectHint() + " Viewer";
el("pinInput").addEventListener("keydown",e=>{if(e.key==="Enter") connect();});
el("joinBtn").addEventListener("click",connect);

function connect(){
  const pin=el("pinInput").value.trim();
  if(!/^\d{4}$/.test(pin)){
    el("loginStatus").textContent="Please enter the 4-digit security PIN.";
    el("loginStatus").classList.add("err");return;
  }
  savedPin=pin;
  userClosed=false;
  clearTimeout(reconnectTimer);
  el("loginStatus").classList.remove("err");
  el("loginStatus").textContent="Connecting securely...";
  el("joinBtn").disabled=true;

  const proto=location.protocol==="https:"?"wss:":"ws:";
  ws=new WebSocket(`${proto}//${location.host}/ws`);
  ws.binaryType="arraybuffer";

  ws.onmessage=ev=>{
    if(ev.data instanceof ArrayBuffer){
      handleBinaryFrame(ev.data);return;
    }
    let msg;try{msg=JSON.parse(ev.data);}catch(_){return;}
    handleJson(msg);
  };
  ws.onerror=()=>{};
  ws.onclose=()=>{
    clearInterval(pingTimer);
    el("joinBtn").disabled=false;
    if(!userClosed && sessionToken){
      el("connPill").textContent="RECONNECTING";
      el("connPill").className="pill warn";
      reconnectTimer=setTimeout(()=>connect(),1800);
    }
  };
}

function handleJson(m){
  const t=m.type;
  if(t==="auth_challenge"){
    const proof=hmacSha256Hex(savedPin,m.nonce);
    ws.send(JSON.stringify({
      type:"auth",
      nonce:m.nonce,
      pin_proof:proof,
      device_type:detectHint(),
      device_name:(el("nameInput").value.trim()||"Web Viewer")
    }));
  }else if(t==="auth_pending"){
    el("loginStatus").classList.remove("err");
    el("loginStatus").textContent="PIN verified — waiting for Host approval...";
  }else if(t==="auth_ok"){
    sessionToken=m.token;
    el("loginScreen").classList.add("hidden");
    el("viewerApp").classList.remove("hidden");
    el("connPill").textContent=m.blackout?"PAUSED":"LIVE";
    el("connPill").className="pill "+(m.blackout?"paused":"live");
    updateControlButtons(!!m.allow_remote_control);
    ws.send(JSON.stringify({type:"request_files"}));
    clearInterval(pingTimer);
    pingTimer=setInterval(()=>{
      if(ws&&ws.readyState===1){
        ws.send(JSON.stringify({type:"ping",ts:performance.now()}));
        ws.send(JSON.stringify({type:"telemetry",latency_ms:lastLatency,fps:lastFps,bitrate_kbps:lastBr}));
      }
    },1000);
    toast("Connected to CastBridge Pro");
  }else if(t==="auth_error"||t==="kicked"){
    userClosed=true;sessionToken="";
    el("viewerApp").classList.add("hidden");
    el("loginScreen").classList.remove("hidden");
    el("loginStatus").textContent=m.message||"Connection refused.";
    el("loginStatus").classList.add("err");
    el("joinBtn").disabled=false;
    if(ws) try{ws.close();}catch(_){}
  }else if(t==="pong"){
    const rtt=Math.max(0,performance.now()-(m.ts||0));
    lastLatency=Math.round(rtt);
    el("hudLat").textContent=lastLatency+" ms";
  }else if(t==="stream_state"){
    el("connPill").textContent=m.blackout?"HOST PAUSED":"LIVE";
    el("connPill").className="pill "+(m.blackout?"paused":"live");
    updateControlButtons(!!m.allow_remote_control);
  }else if(t==="clipboard_sync"){
    el("clipText").value=m.text||"";
    el("clipMeta").textContent=`From ${m.sender_name||"Host"} at ${new Date().toLocaleTimeString()}`;
    toast("Clipboard received from "+(m.sender_name||"Host"));
  }else if(t==="file_list"){
    renderFiles(m.files||[]);
  }else if(t==="file_offered"){
    refreshFiles();
    toast("New file shared: "+(m.file&&m.file.name||"file"));
  }else if(t==="control_result"){
    toast(m.ok ? ("Sent: "+m.message) : m.message);
  }else if(t==="annotations_cleared"){
    toast("Annotations cleared");
  }
}

function handleBinaryFrame(buf){
  byteCount+=buf.byteLength;
  const view=new Uint8Array(buf);
  let jpegBytes=view;
  if(view.length>12 && view[0]===0x43 && view[1]===0x42 && view[2]===0x46 && view[3]===0x50){
    const dv=new DataView(buf);
    const w=dv.getUint16(8,false), h=dv.getUint16(10,false);
    if(w>0&&h>0) el("hudRes").textContent=w+"×"+h;
    jpegBytes=view.subarray(12);
  }
  frameCount++;
  const now=performance.now();
  if(now-lastHudTs>=1000){
    const dt=(now-lastHudTs)/1000;
    lastFps=+(frameCount/dt).toFixed(1);
    lastBr=+(byteCount/1024/dt).toFixed(0);
    el("hudFps").textContent=lastFps+" FPS";
    el("hudBr").textContent=lastBr+" KB/s";
    frameCount=0;byteCount=0;lastHudTs=now;
  }
  pendingFrameBlob=new Blob([jpegBytes],{type:"image/jpeg"});
  if(!decodingFrame) decodeNextFrame();
}

async function decodeNextFrame(){
  if(!pendingFrameBlob) return;
  decodingFrame=true;
  const blob=pendingFrameBlob;pendingFrameBlob=null;
  try{
    const bmp=await createImageBitmap(blob);
    if(canvas.width!==bmp.width||canvas.height!==bmp.height){canvas.width=bmp.width;canvas.height=bmp.height;}
    ctx.drawImage(bmp,0,0);
    bmp.close();
    el("waitingOverlay").classList.add("hidden");
  }catch(_){
    const url=URL.createObjectURL(blob);
    const img=new Image();
    img.onload=()=>{
      if(canvas.width!==img.width||canvas.height!==img.height){canvas.width=img.width;canvas.height=img.height;}
      ctx.drawImage(img,0,0);URL.revokeObjectURL(url);el("waitingOverlay").classList.add("hidden");
    };
    img.onerror=()=>URL.revokeObjectURL(url);
    img.src=url;
  }finally{
    decodingFrame=false;
    if(pendingFrameBlob) decodeNextFrame();
  }
}

function normCoords(e){
  const r=canvas.getBoundingClientRect();
  return {
    x:Math.min(1,Math.max(0,(e.clientX-r.left)/Math.max(1,r.width))),
    y:Math.min(1,Math.max(0,(e.clientY-r.top)/Math.max(1,r.height)))
  };
}
function sendJson(obj){if(ws&&ws.readyState===1) ws.send(JSON.stringify(obj));}

canvas.addEventListener("pointerdown",e=>{
  if(annMode==="off") return;
  canvas.setPointerCapture(e.pointerId);
  const p=normCoords(e);
  if(annMode==="laser"){
    drawing=true;sendJson({type:"laser",x:p.x,y:p.y,color:annColor,active:true});
  }else if(annMode==="draw"){
    drawing=true;strokeId=Math.random().toString(36).slice(2,10);
    sendJson({type:"draw_start",stroke_id:strokeId,x:p.x,y:p.y,color:annColor,size:5});
  }
});
canvas.addEventListener("pointermove",e=>{
  if(!drawing||annMode==="off") return;
  const p=normCoords(e);
  if(annMode==="laser"){
    const now=performance.now();
    if(now-lastLaserTs>=28){lastLaserTs=now;sendJson({type:"laser",x:p.x,y:p.y,color:annColor,active:true});}
  }else if(annMode==="draw"){
    sendJson({type:"draw_point",stroke_id:strokeId,x:p.x,y:p.y});
  }
});
function endPointer(){
  if(!drawing) return;drawing=false;
  if(annMode==="laser") sendJson({type:"laser",x:0,y:0,color:annColor,active:false});
  else if(annMode==="draw"&&strokeId){sendJson({type:"draw_end",stroke_id:strokeId});strokeId="";}
}
canvas.addEventListener("pointerup",endPointer);
canvas.addEventListener("pointercancel",endPointer);

function setMode(m){
  annMode=m;
  el("modeOff").classList.toggle("active",m==="off");
  el("modeLaser").classList.toggle("active",m==="laser");
  el("modeDraw").classList.toggle("active",m==="draw");
}
el("modeOff").onclick=()=>setMode("off");
el("modeLaser").onclick=()=>setMode("laser");
el("modeDraw").onclick=()=>setMode("draw");
el("colRed").onclick=()=>{annColor="red";el("colRed").classList.add("active");el("colCyan").classList.remove("active");};
el("colCyan").onclick=()=>{annColor="cyan";el("colCyan").classList.add("active");el("colRed").classList.remove("active");};
el("clearAnnBtn").onclick=()=>sendJson({type:"clear_annotations"});

function updateControlButtons(enabled){
  document.querySelectorAll(".ctrlBtn").forEach(b=>{b.disabled=!enabled;});
}
document.querySelectorAll(".ctrlBtn").forEach(b=>{
  b.addEventListener("click",()=>sendJson({type:"remote_control",action:b.dataset.action}));
});

el("fsBtn").onclick=()=>{
  if(!document.fullscreenElement) document.documentElement.requestFullscreen?.().catch(()=>{});
  else document.exitFullscreen?.().catch(()=>{});
};
el("shotBtn").onclick=()=>{
  canvas.toBlob(blob=>{
    if(!blob) return;
    const a=document.createElement("a");
    a.href=URL.createObjectURL(blob);
    a.download="castbridge_"+new Date().toISOString().replace(/[:.]/g,"-")+".jpg";
    a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1500);
    toast("Screenshot saved");
  },"image/jpeg",0.92);
};
el("discBtn").onclick=()=>{
  userClosed=true;sessionToken="";clearInterval(pingTimer);clearTimeout(reconnectTimer);
  if(ws) try{ws.close();}catch(_){}
  el("viewerApp").classList.add("hidden");
  el("loginScreen").classList.remove("hidden");
  el("loginStatus").textContent="Disconnected.";
};

// Drawer: Clipboard & File Drop
el("drawerBtn").onclick=()=>{el("bridgeDrawer").classList.add("open");refreshFiles();};
el("closeDrawerBtn").onclick=()=>el("bridgeDrawer").classList.remove("open");
el("pushClipBtn").onclick=()=>{
  const txt=el("clipText").value;
  if(!txt.trim()) return;
  sendJson({type:"clipboard_push",text:txt});
  toast("Pushed clipboard to Host");
};
el("copyClipBtn").onclick=async()=>{
  const txt=el("clipText").value;if(!txt) return;
  try{await navigator.clipboard.writeText(txt);toast("Copied to clipboard");}
  catch(_){el("clipText").select();document.execCommand("copy");toast("Copied");}
};
async function refreshFiles(){
  if(!sessionToken) return;
  try{
    const r=await fetch("/api/files",{headers:{"X-CastBridge-Token":sessionToken}});
    if(r.ok){const d=await r.json();renderFiles(d.files||[]);}
  }catch(_){}
}
el("refreshFilesBtn").onclick=refreshFiles;
function renderFiles(files){
  const host=el("fileList");host.innerHTML="";
  if(!files.length){host.innerHTML='<div class="sub" style="margin-top:8px;">No shared files yet.</div>';return;}
  files.forEach(f=>{
    const row=document.createElement("div");row.className="fileItem";
    const name=document.createElement("div");name.className="fileName";
    name.textContent=`${f.name} (${fmtBytes(f.size||0)})`;
    const btn=document.createElement("a");btn.className="tbtn active";btn.textContent="Download";
    btn.href=`/api/files/${encodeURIComponent(f.file_id)}/download?token=${encodeURIComponent(sessionToken)}`;
    btn.download=f.name;
    row.appendChild(name);row.appendChild(btn);host.appendChild(row);
  });
}
el("uploadBtn").onclick=()=>{
  const f=el("fileInput").files[0];
  if(!f){toast("Pick a file first");return;}
  const url=`/api/files/upload?name=${encodeURIComponent(f.name)}&size=${f.size}&sender=${encodeURIComponent(el("nameInput").value||"Web Viewer")}`;
  const xhr=new XMLHttpRequest();
  xhr.open("POST",url,true);
  xhr.setRequestHeader("X-CastBridge-Token",sessionToken);
  xhr.setRequestHeader("Content-Type","application/octet-stream");
  xhr.upload.onprogress=ev=>{
    if(ev.lengthComputable){
      const pct=Math.round((ev.loaded/ev.total)*100);
      el("uploadFill").style.width=pct+"%";
      el("uploadText").textContent=`Uploading ${pct}% (${fmtBytes(ev.loaded)} / ${fmtBytes(ev.total)})`;
    }
  };
  xhr.onload=()=>{
    if(xhr.status>=200&&xhr.status<300){
      el("uploadFill").style.width="100%";el("uploadText").textContent="Uploaded "+f.name;
      toast("File sent to Host");refreshFiles();
    }else{
      el("uploadText").textContent="Upload failed ("+xhr.status+")";
    }
  };
  xhr.onerror=()=>{el("uploadText").textContent="Network upload error";};
  xhr.send(f);
};
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Connected WebSocket Client Slot (per-viewer bounded latest-frame queue)
# ---------------------------------------------------------------------------


@dataclass
class _WSClientSlot:
    session: ClientSession
    ws: web.WebSocketResponse
    latest_frame: Optional[bytes] = None
    frame_event: asyncio.Event = field(default_factory=asyncio.Event)
    closed: bool = False
    sender_task: Optional[asyncio.Task] = None


# ---------------------------------------------------------------------------
# Main Host Streaming Engine & Embedded Server
# ---------------------------------------------------------------------------


class CastBridgeHost:
    """
    Coordinates screen/whiteboard capture, adaptive JPEG encoding, auto-bandwidth
    throttling, live laser/highlighter compositing, .avi recording, zero-trust
    authentication, clipboard/file drop APIs, and embedded aiohttp HTTP/WS server.
    """

    def __init__(
        self,
        guard: Optional[SessionGuard] = None,
        transfer: Optional[BridgeTransferManager] = None,
        bind_host: str = "0.0.0.0",
        port: int = 8765,
    ) -> None:
        self.guard = guard or SessionGuard()
        self.transfer = transfer or BridgeTransferManager()
        self.annotations = AnnotationState()
        self.capture = MonitorCaptureSource()
        self.recorder = MJPEGAviRecorder()

        self.bind_host = bind_host
        self.port = int(port)

        # User-configured streaming targets
        self.monitor_id: int = 1 if (MSS_AVAILABLE and not _IS_MOBILE) else MonitorCaptureSource.WHITEBOARD_ID
        self.custom_region: Optional[dict[str, int]] = None
        self.resolution_preset: str = "720p"
        self.target_fps: int = 30
        self.target_quality: int = 72
        self.auto_throttle: bool = True

        # Effective (possibly throttled) runtime values
        self.effective_resolution: str = "720p"
        self.effective_fps: int = 30
        self.effective_quality: int = 72
        self.is_throttled: bool = False
        self._last_throttle_adjust: float = 0.0
        self._last_healthy_ts: float = time.monotonic()

        # Runtime telemetry
        self.capture_fps: float = 0.0
        self.bandwidth_kbps: float = 0.0
        self.last_frame_size: tuple[int, int] = (0, 0)
        self.latest_jpeg: Optional[bytes] = None
        self._frame_seq: int = 0
        self._is_running: bool = False
        self._lan_ip: str = detect_lan_ip()

        # aiohttp internals
        self._runner: Optional[web.AppRunner] = None
        self._site: Optional[web.TCPSite] = None
        self._capture_task: Optional[asyncio.Task] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._clients: dict[str, _WSClientSlot] = {}
        self._blackout_cache: Optional[bytes] = None
        self._blackout_cache_ts: float = 0.0

        # Callbacks for UI layer
        self.on_preview_frame: Optional[Callable[[bytes, dict[str, Any]], Any]] = None
        self.on_status_change: Optional[Callable[[], Any]] = None
        self.on_clipboard: Optional[Callable[[ClipboardEntry], Any]] = None
        self.on_file_received: Optional[Callable[[SharedFile], Any]] = None
        self.on_error: Optional[Callable[[str], Any]] = None

        self.guard.add_kick_listener(self._handle_kick_event)
        self.guard.add_change_listener(self._schedule_state_broadcast)

    @property
    def is_running(self) -> bool:
        return self._is_running

    @property
    def lan_ip(self) -> str:
        return self._lan_ip

    @property
    def lan_url(self) -> str:
        return f"http://{self._lan_ip}:{self.port}"

    def refresh_lan_ip(self) -> str:
        self._lan_ip = detect_lan_ip()
        return self._lan_ip

    def list_monitors(self) -> list[dict[str, Any]]:
        monitors = self.capture.list_monitors()
        valid_ids = {m["id"] for m in monitors}
        if self.monitor_id not in valid_ids and self.monitor_id != MonitorCaptureSource.CUSTOM_REGION_ID:
            self.monitor_id = monitors[0]["id"]
        return monitors

    # --- Live setting setters ---

    def set_monitor(self, monitor_id: int, custom_region: Optional[dict[str, int]] = None) -> None:
        self.monitor_id = int(monitor_id)
        if custom_region is not None:
            self.custom_region = dict(custom_region)
        self.guard.log_event("info", f"Switched capture source to #{self.monitor_id}.")
        self._schedule_state_broadcast()

    def set_resolution(self, preset: str) -> None:
        if preset in RESOLUTION_PRESETS:
            self.resolution_preset = preset
            self.effective_resolution = preset
            self.is_throttled = False
            self._schedule_state_broadcast()

    def set_fps(self, fps: int) -> None:
        val = max(5, min(60, int(fps)))
        self.target_fps = val
        self.effective_fps = val
        self._schedule_state_broadcast()

    def set_quality(self, quality: int) -> None:
        val = max(40, min(90, int(quality)))
        self.target_quality = val
        self.effective_quality = val
        self._schedule_state_broadcast()

    def set_auto_throttle(self, enabled: bool) -> None:
        self.auto_throttle = bool(enabled)
        if not enabled:
            self.effective_resolution = self.resolution_preset
            self.effective_fps = self.target_fps
            self.effective_quality = self.target_quality
            self.is_throttled = False
        self._schedule_state_broadcast()

    def set_blackout(self, enabled: bool) -> None:
        self._blackout_cache = None
        self.guard.set_blackout(enabled)
        self._schedule_state_broadcast()

    def set_allow_remote_control(self, enabled: bool) -> None:
        self.guard.set_allow_remote_control(enabled)
        self._schedule_state_broadcast()

    def set_require_approval(self, enabled: bool) -> None:
        self.guard.set_require_approval(enabled)

    def clear_annotations(self) -> None:
        self.annotations.clear_all()
        self._schedule_json_broadcast({"type": "annotations_cleared"})

    def start_recording(self, output_path: Optional[Path] = None) -> Path:
        path = self.recorder.start(output_path=output_path, fps=min(30, self.effective_fps), prefix="host_cast")
        self.guard.log_event("info", f"Started host recording: {path.name}")
        if self.on_status_change:
            self.on_status_change()
        return path

    def stop_recording(self) -> Optional[Path]:
        path = self.recorder.stop()
        if path:
            self.guard.log_event("ok", f"Saved recording: {path.name}")
        if self.on_status_change:
            self.on_status_change()
        return path

    # --- Clipboard & File Sharing ---

    async def push_clipboard(self, text: str, sender_name: str = "Host") -> Optional[ClipboardEntry]:
        entry = self.transfer.record_clipboard(text, sender_id="host", sender_name=sender_name, direction="sent")
        if entry is not None:
            await self._broadcast_json({"type": "clipboard_sync", **entry.to_dict()})
        return entry

    async def share_file(self, file_path: str | Path, sender_name: str = "Host") -> SharedFile:
        shared = self.transfer.register_shared_file(file_path, sender_name=sender_name, direction="shared")
        self.guard.log_event("info", f"Shared file: {shared.name} ({format_bytes(shared.size)})")
        await self._broadcast_json({"type": "file_offered", "file": shared.to_dict()})
        await self._broadcast_json(
            {"type": "file_list", "files": [f.to_dict() for f in self.transfer.list_files()]}
        )
        return shared

    # --- Adaptive Bandwidth Throttle ---

    def _update_throttle(self) -> None:
        if not self.auto_throttle:
            self.effective_resolution = self.resolution_preset
            self.effective_fps = self.target_fps
            self.effective_quality = self.target_quality
            self.is_throttled = False
            return

        now = time.monotonic()
        if now - self._last_throttle_adjust < 1.5:
            return

        max_rtt = self.guard.max_viewer_latency_ms()
        target_res_idx = RESOLUTION_ORDER.index(self.resolution_preset)
        eff_res_idx = RESOLUTION_ORDER.index(self.effective_resolution)

        if max_rtt > 150.0:
            self._last_throttle_adjust = now
            self._last_healthy_ts = now
            if self.effective_quality > 45:
                self.effective_quality = max(40, self.effective_quality - 10)
            elif eff_res_idx < len(RESOLUTION_ORDER) - 1:
                self.effective_resolution = RESOLUTION_ORDER[eff_res_idx + 1]
            elif self.effective_fps > 15:
                self.effective_fps = max(15, self.effective_fps // 2)
            self.is_throttled = (
                self.effective_quality < self.target_quality
                or self.effective_resolution != self.resolution_preset
                or self.effective_fps < self.target_fps
            )
            self._schedule_state_broadcast()
        elif max_rtt > 0 and max_rtt < 95.0 and (now - self._last_healthy_ts) > 3.0 and self.is_throttled:
            self._last_throttle_adjust = now
            if self.effective_fps < self.target_fps:
                self.effective_fps = min(self.target_fps, self.effective_fps * 2)
            elif eff_res_idx > target_res_idx:
                self.effective_resolution = RESOLUTION_ORDER[eff_res_idx - 1]
            elif self.effective_quality < self.target_quality:
                self.effective_quality = min(self.target_quality, self.effective_quality + 10)
            self.is_throttled = (
                self.effective_quality < self.target_quality
                or self.effective_resolution != self.resolution_preset
                or self.effective_fps < self.target_fps
            )
            self._schedule_state_broadcast()
        elif max_rtt == 0:
            self._last_healthy_ts = now

    # --- Server lifecycle ---

    def _build_app(self) -> web.Application:
        @web.middleware
        async def security_headers(request: web.Request, handler: Any) -> web.StreamResponse:
            resp = await handler(request)
            resp.headers.setdefault("X-Content-Type-Options", "nosniff")
            resp.headers.setdefault("Referrer-Policy", "no-referrer")
            resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
            return resp

        app = web.Application(middlewares=[security_headers], client_max_size=0)
        app.router.add_get("/", self._http_index)
        app.router.add_get("/api/info", self._http_info)
        app.router.add_get("/api/auth/challenge", self._http_challenge)
        app.router.add_get("/api/files", self._http_list_files)
        app.router.add_post("/api/files/upload", self._http_upload_file)
        app.router.add_get("/api/files/{file_id}/download", self._http_download_file)
        app.router.add_get("/api/clipboard", self._http_get_clipboard)
        app.router.add_post("/api/clipboard", self._http_post_clipboard)
        app.router.add_get("/ws", self._ws_handler)
        return app

    async def start(self) -> None:
        if self._is_running:
            return
        self._loop = asyncio.get_running_loop()
        self.refresh_lan_ip()
        self.list_monitors()

        self.effective_resolution = self.resolution_preset
        self.effective_fps = self.target_fps
        self.effective_quality = self.target_quality
        self.is_throttled = False

        app = self._build_app()
        self._runner = web.AppRunner(app, access_log=None)
        await self._runner.setup()
        try:
            self._site = web.TCPSite(self._runner, self.bind_host, self.port, reuse_address=True)
            await self._site.start()
        except OSError as exc:
            await self._runner.cleanup()
            self._runner = None
            self._site = None
            raise RuntimeError(f"Could not bind port {self.port}: {exc}") from exc

        self._is_running = True
        self._capture_task = asyncio.create_task(self._capture_loop())
        self.guard.log_event("ok", f"Host server LIVE at {self.lan_url} (bound {self.bind_host}:{self.port})")
        if self.on_status_change:
            self.on_status_change()

    async def stop(self) -> None:
        if not self._is_running and self._runner is None:
            return
        self._is_running = False

        if self.recorder.is_recording:
            self.recorder.stop()

        if self._capture_task is not None:
            self._capture_task.cancel()
            try:
                await self._capture_task
            except asyncio.CancelledError:
                pass
            self._capture_task = None

        # Close all active WebSocket clients cleanly
        slots = list(self._clients.values())
        self._clients.clear()
        for slot in slots:
            slot.closed = True
            slot.frame_event.set()
            if slot.sender_task is not None:
                slot.sender_task.cancel()
            try:
                await slot.ws.close(message=b"Host stopped stream.")
            except Exception:
                pass

        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None
            self._site = None

        self.guard.log_event("info", "Host server stopped.")
        if self.on_status_change:
            self.on_status_change()

    # --- Helpers for auth & state ---

    def _get_client_ip(self, request: web.Request) -> str:
        return request.remote or "unknown"

    def _require_auth(self, request: web.Request) -> Optional[ClientSession]:
        token = request.headers.get("X-CastBridge-Token") or request.query.get("token")
        sess = self.guard.get_session_by_token(token)
        if sess is None or not sess.is_approved:
            return None
        return sess

    def _state_payload(self) -> dict[str, Any]:
        return {
            "type": "stream_state",
            "room_code": self.guard.room_code,
            "blackout": self.guard.blackout,
            "allow_remote_control": self.guard.allow_remote_control,
            "monitor_id": self.monitor_id,
            "effective_resolution": self.effective_resolution,
            "effective_fps": self.effective_fps,
            "effective_quality": self.effective_quality,
            "throttled": self.is_throttled,
            "viewers": self.guard.active_viewer_count(),
        }

    def _schedule_state_broadcast(self) -> None:
        self._schedule_json_broadcast(self._state_payload())

    def _schedule_json_broadcast(self, payload: dict[str, Any]) -> None:
        if not self._is_running or self._loop is None:
            return
        try:
            self._loop.call_soon_threadsafe(lambda: asyncio.create_task(self._broadcast_json(payload)))
        except RuntimeError:
            pass

    async def _broadcast_json(self, payload: dict[str, Any], exclude_sid: Optional[str] = None) -> None:
        raw = json.dumps(payload)
        for sid, slot in list(self._clients.items()):
            if sid == exclude_sid or slot.closed or slot.ws.closed:
                continue
            if not slot.session.is_approved:
                continue
            try:
                await slot.ws.send_str(raw)
            except Exception:
                pass

    def _handle_kick_event(self, session: ClientSession, reason: str) -> None:
        if self._loop is None:
            return

        async def _close_slot() -> None:
            slot = self._clients.pop(session.session_id, None)
            if slot is None:
                return
            slot.closed = True
            slot.frame_event.set()
            try:
                await slot.ws.send_json({"type": "kicked", "message": reason})
            except Exception:
                pass
            try:
                await slot.ws.close(message=reason.encode("utf-8", errors="ignore"))
            except Exception:
                pass

        try:
            self._loop.call_soon_threadsafe(lambda: asyncio.create_task(_close_slot()))
        except RuntimeError:
            pass

    # --- HTTP Endpoints ---

    async def _http_index(self, request: web.Request) -> web.Response:
        if self.guard.is_ip_banned(self._get_client_ip(request)):
            return web.Response(text="Access denied: IP banned.", status=403)
        return web.Response(text=HTML5_VIEWER_HTML, content_type="text/html", charset="utf-8")

    async def _http_info(self, request: web.Request) -> web.Response:
        return web.json_response(
            {
                "app": "CastBridge Pro",
                "version": "1.0.0",
                "room_code": self.guard.room_code,
                "requires_pin": True,
                "requires_approval": self.guard.require_approval,
                "allow_remote_control": self.guard.allow_remote_control,
                "blackout": self.guard.blackout,
                "host_platform": "Android" if _IS_MOBILE else platform.system(),
                "viewers": self.guard.active_viewer_count(),
            }
        )

    async def _http_challenge(self, request: web.Request) -> web.Response:
        ip = self._get_client_ip(request)
        if self.guard.is_ip_banned(ip):
            return web.json_response({"error": "IP banned."}, status=403)
        nonce = self.guard.issue_nonce(ip)
        return web.json_response({"nonce": nonce})

    async def _http_list_files(self, request: web.Request) -> web.Response:
        if self._require_auth(request) is None:
            return web.json_response({"error": "Unauthorized"}, status=401)
        return web.json_response({"files": [f.to_dict() for f in self.transfer.list_files()]})

    async def _http_upload_file(self, request: web.Request) -> web.Response:
        sess = self._require_auth(request)
        if sess is None:
            return web.json_response({"error": "Unauthorized"}, status=401)

        raw_name = request.query.get("name") or ""
        sender = request.query.get("sender") or sess.device_name or "Viewer"
        size_hint = 0
        try:
            size_hint = int(request.query.get("size") or request.content_length or 0)
        except ValueError:
            size_hint = 0

        try:
            if request.content_type.startswith("multipart/"):
                reader = await request.multipart()
                field_part = await reader.next()
                if field_part is None:
                    return web.json_response({"error": "No file part provided."}, status=400)
                fname = raw_name or field_part.filename or f"upload_{int(time.time())}.bin"

                async def _mp_chunks():
                    while True:
                        chunk = await field_part.read_chunk(CHUNK_SIZE)
                        if not chunk:
                            break
                        yield chunk

                shared = await self.transfer.save_stream_to_file(
                    _mp_chunks(), filename=fname, total_bytes=size_hint, sender_name=sender
                )
            else:
                fname = raw_name or f"upload_{int(time.time())}.bin"

                async def _body_chunks():
                    async for chunk in request.content.iter_chunked(CHUNK_SIZE):
                        yield chunk

                shared = await self.transfer.save_stream_to_file(
                    _body_chunks(), filename=fname, total_bytes=size_hint, sender_name=sender
                )
        except Exception as exc:
            return web.json_response({"error": str(exc)}, status=400)

        self.guard.log_event("ok", f"Received file {shared.name} ({format_bytes(shared.size)}) from {sender}.")
        if self.on_file_received:
            self.on_file_received(shared)
        await self._broadcast_json({"type": "file_offered", "file": shared.to_dict()})
        await self._broadcast_json(
            {"type": "file_list", "files": [f.to_dict() for f in self.transfer.list_files()]}
        )
        return web.json_response({"ok": True, "file": shared.to_dict()})

    async def _http_download_file(self, request: web.Request) -> web.StreamResponse:
        if self._require_auth(request) is None:
            return web.json_response({"error": "Unauthorized"}, status=401)
        fid = request.match_info.get("file_id", "")
        shared = self.transfer.get_file(fid)
        if shared is None or shared.path is None or not shared.path.is_file():
            return web.json_response({"error": "File not found."}, status=404)

        safe_name = sanitize_filename(shared.name)
        file_size = shared.path.stat().st_size
        resp = web.StreamResponse(
            status=200,
            headers={
                "Content-Type": shared.mime_type or "application/octet-stream",
                "Content-Length": str(file_size),
                "Content-Disposition": f"attachment; filename=\"{safe_name}\"; filename*=UTF-8''{quote(safe_name)}",
                "X-Content-Type-Options": "nosniff",
            },
        )
        await resp.prepare(request)
        with shared.path.open("rb") as fh:
            while True:
                chunk = fh.read(CHUNK_SIZE)
                if not chunk:
                    break
                await resp.write(chunk)
        await resp.write_eof()
        return resp

    async def _http_get_clipboard(self, request: web.Request) -> web.Response:
        if self._require_auth(request) is None:
            return web.json_response({"error": "Unauthorized"}, status=401)
        latest = self.transfer.latest_clipboard()
        return web.json_response({"clipboard": latest.to_dict() if latest else None})

    async def _http_post_clipboard(self, request: web.Request) -> web.Response:
        sess = self._require_auth(request)
        if sess is None:
            return web.json_response({"error": "Unauthorized"}, status=401)
        try:
            body = await request.json()
        except Exception:
            return web.json_response({"error": "Invalid JSON"}, status=400)
        text = str(body.get("text") or "")
        entry = self.transfer.record_clipboard(text, sender_id=sess.session_id, sender_name=sess.device_name)
        if entry is not None:
            if self.on_clipboard:
                self.on_clipboard(entry)
            await self._broadcast_json({"type": "clipboard_sync", **entry.to_dict()}, exclude_sid=sess.session_id)
        return web.json_response({"ok": True})

    # --- WebSocket Endpoint ---

    async def _ws_sender_loop(self, slot: _WSClientSlot) -> None:
        """Per-client latest-frame sender so a slow viewer never stalls others."""
        try:
            while not slot.closed and not slot.ws.closed:
                await slot.frame_event.wait()
                slot.frame_event.clear()
                if slot.closed or slot.ws.closed:
                    break
                payload = slot.latest_frame
                slot.latest_frame = None
                if payload is None or not slot.session.is_approved:
                    continue
                try:
                    await slot.ws.send_bytes(payload)
                    self.guard.update_telemetry(slot.session.session_id, bytes_sent_delta=len(payload))
                except Exception:
                    break
        except asyncio.CancelledError:
            pass

    async def _ws_handler(self, request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse(heartbeat=25.0, max_msg_size=8 * 1024 * 1024)
        await ws.prepare(request)

        ip = self._get_client_ip(request)
        if self.guard.is_ip_banned(ip):
            await ws.send_json({"type": "auth_error", "message": "Your IP address is banned from this room."})
            await ws.close()
            return ws

        # Issue challenge nonce immediately
        nonce = self.guard.issue_nonce(ip)
        await ws.send_json(
            {"type": "auth_challenge", "nonce": nonce, "room_code": self.guard.room_code}
        )

        # Wait up to 20s for auth reply
        try:
            first_msg = await asyncio.wait_for(ws.receive(), timeout=20.0)
        except Exception:
            await ws.close()
            return ws

        if first_msg.type != WSMsgType.TEXT:
            await ws.close()
            return ws

        try:
            auth_data = json.loads(first_msg.data)
        except Exception:
            await ws.send_json({"type": "auth_error", "message": "Malformed auth packet."})
            await ws.close()
            return ws

        if auth_data.get("type") != "auth":
            await ws.send_json({"type": "auth_error", "message": "Expected auth handshake."})
            await ws.close()
            return ws

        pin_proof = str(auth_data.get("pin_proof") or "")
        used_nonce = str(auth_data.get("nonce") or nonce)
        ok, msg = self.guard.verify_pin_proof(ip, used_nonce, pin_proof)
        if not ok:
            await ws.send_json({"type": "auth_error", "message": msg})
            await ws.close()
            return ws

        ua = request.headers.get("User-Agent", "")
        device_type = detect_device_type(ua, str(auth_data.get("device_type") or ""))
        device_name = str(auth_data.get("device_name") or f"{device_type} Viewer").strip()[:40]

        need_approval = self.guard.require_approval
        session = self.guard.create_session(ip, device_type=device_type, device_name=device_name, approved=not need_approval)
        slot = _WSClientSlot(session=session, ws=ws)
        self._clients[session.session_id] = slot

        try:
            if need_approval:
                await ws.send_json({"type": "auth_pending", "message": "Waiting for host approval..."})
                req = self.guard.request_approval(session)
                wait_task = asyncio.create_task(req.event.wait())
                try:
                    await asyncio.wait_for(wait_task, timeout=60.0)
                except asyncio.TimeoutError:
                    self.guard.resolve_approval(req.request_id, "deny")
                    await ws.send_json({"type": "auth_error", "message": "Approval request timed out."})
                    await ws.close()
                    return ws

                if req.decision != "approve" or not session.is_approved:
                    if not ws.closed:
                        await ws.send_json({"type": "auth_error", "message": "Connection denied by host."})
                        await ws.close()
                    return ws

            # Approved! Complete handshake and start per-client sender task.
            await ws.send_json(
                {
                    "type": "auth_ok",
                    "session_id": session.session_id,
                    "token": session.token,
                    "room_code": self.guard.room_code,
                    "blackout": self.guard.blackout,
                    "allow_remote_control": self.guard.allow_remote_control,
                }
            )
            await ws.send_json(self._state_payload())

            # Immediately push latest frame if available
            if self.latest_jpeg is not None:
                fw, fh = self.last_frame_size
                slot.latest_frame = pack_video_frame(self._frame_seq, fw, fh, self.latest_jpeg)
                slot.frame_event.set()

            slot.sender_task = asyncio.create_task(self._ws_sender_loop(slot))

            async for ws_msg in ws:
                if slot.closed or session.is_kicked:
                    break
                if ws_msg.type == WSMsgType.TEXT:
                    await self._handle_client_message(session, ws, ws_msg.data)
                elif ws_msg.type in (WSMsgType.CLOSE, WSMsgType.ERROR):
                    break
        finally:
            slot.closed = True
            slot.frame_event.set()
            if slot.sender_task is not None:
                slot.sender_task.cancel()
                try:
                    await slot.sender_task
                except asyncio.CancelledError:
                    pass
            self._clients.pop(session.session_id, None)
            self.guard.remove_session(session.session_id)

        return ws

    async def _handle_client_message(self, session: ClientSession, ws: web.WebSocketResponse, raw: str) -> None:
        try:
            msg = json.loads(raw)
        except Exception:
            return
        mtype = msg.get("type")

        if mtype == "ping":
            await ws.send_json({"type": "pong", "ts": msg.get("ts", 0)})
            return

        if mtype == "telemetry":
            self.guard.update_telemetry(
                session.session_id,
                latency_ms=msg.get("latency_ms"),
                fps=msg.get("fps"),
                bitrate_kbps=msg.get("bitrate_kbps"),
            )
            return

        if mtype == "laser":
            self.annotations.update_laser(
                session.session_id,
                msg.get("x", 0.5),
                msg.get("y", 0.5),
                color=str(msg.get("color") or "red"),
                active=bool(msg.get("active", True)),
            )
            return

        if mtype == "draw_start":
            self.annotations.start_stroke(
                session.session_id,
                str(msg.get("stroke_id") or "s0"),
                msg.get("x", 0.5),
                msg.get("y", 0.5),
                color=str(msg.get("color") or "cyan"),
                size=int(msg.get("size") or 5),
            )
            return

        if mtype == "draw_point":
            self.annotations.add_stroke_point(
                session.session_id,
                str(msg.get("stroke_id") or "s0"),
                msg.get("x", 0.5),
                msg.get("y", 0.5),
            )
            return

        if mtype == "draw_end":
            self.annotations.end_stroke(session.session_id, str(msg.get("stroke_id") or "s0"))
            return

        if mtype == "clear_annotations":
            self.clear_annotations()
            return

        if mtype == "remote_control":
            action = str(msg.get("action") or "")
            if not self.guard.allow_remote_control:
                await ws.send_json(
                    {"type": "control_result", "ok": False, "message": "Remote control is locked by the host."}
                )
                return
            ok, result_msg = await asyncio.to_thread(dispatch_remote_action, action)
            self.guard.log_event(
                "info" if ok else "warn",
                f"{session.device_name} control '{action}': {result_msg}",
            )
            await ws.send_json({"type": "control_result", "ok": ok, "message": result_msg})
            return

        if mtype == "clipboard_push":
            text = str(msg.get("text") or "")
            entry = self.transfer.record_clipboard(text, sender_id=session.session_id, sender_name=session.device_name)
            if entry is not None:
                self.guard.log_event("info", f"Clipboard synced from {session.device_name}.")
                if self.on_clipboard:
                    self.on_clipboard(entry)
                await self._broadcast_json(
                    {"type": "clipboard_sync", **entry.to_dict()}, exclude_sid=session.session_id
                )
            return

        if mtype == "request_files":
            await ws.send_json({"type": "file_list", "files": [f.to_dict() for f in self.transfer.list_files()]})
            return

    # --- Capture, Encode & Broadcast Loop ---

    def _capture_and_encode_sync(self) -> tuple[bytes, int, int]:
        """Runs in worker thread: capture -> blackout/annotations -> resize -> JPEG."""
        if self.guard.blackout:
            now = time.monotonic()
            if self._blackout_cache is None or (now - self._blackout_cache_ts) >= 1.0:
                banner = render_blackout_banner(self.guard.formatted_room_code())
                buf = io.BytesIO()
                banner.save(buf, format="JPEG", quality=70)
                self._blackout_cache = buf.getvalue()
                self._blackout_cache_ts = now
            return self._blackout_cache, 1280, 720

        img = self.capture.grab(
            self.monitor_id,
            self.custom_region,
            self.guard.formatted_room_code(),
            self.lan_url,
            self.guard.active_viewer_count(),
            self.capture_fps,
            self.guard.max_viewer_latency_ms(),
        )

        # Resize before compositing annotations so CPU stays low at 1080p/4K
        max_w, max_h = RESOLUTION_PRESETS.get(self.effective_resolution, (1280, 720))
        if img.width > max_w or img.height > max_h:
            img.thumbnail((max_w, max_h), Image.Resampling.BILINEAR)

        # Composite glowing laser pointers & highlighter strokes
        img = self.annotations.composite_onto(img)

        buf = io.BytesIO()
        q = int(max(40, min(90, self.effective_quality)))
        subsampling = 2 if q < 70 else 1
        img.save(buf, format="JPEG", quality=q, subsampling=subsampling, optimize=False)
        return buf.getvalue(), img.width, img.height

    async def _capture_loop(self) -> None:
        frames_window = 0
        bytes_window = 0
        window_start = time.monotonic()
        last_preview_push = 0.0

        try:
            while self._is_running:
                tick_start = time.monotonic()
                self._update_throttle()

                # When privacy blackout is active, refresh slowly to save CPU/battery.
                target_fps = 2 if self.guard.blackout else max(5, self.effective_fps)
                frame_interval = 1.0 / target_fps

                try:
                    jpeg_bytes, w, h = await asyncio.to_thread(self._capture_and_encode_sync)
                except Exception as exc:
                    if self.on_error:
                        self.on_error(str(exc))
                    await asyncio.sleep(0.25)
                    continue

                self._frame_seq += 1
                self.latest_jpeg = jpeg_bytes
                self.last_frame_size = (w, h)

                # Record locally if enabled
                if self.recorder.is_recording:
                    await asyncio.to_thread(self.recorder.write_jpeg, jpeg_bytes)

                # Fan out latest frame to approved viewers (non-blocking)
                active_slots = [s for s in list(self._clients.values()) if s.session.is_approved and not s.closed]
                if active_slots:
                    packet = pack_video_frame(self._frame_seq, w, h, jpeg_bytes)
                    for slot in active_slots:
                        slot.latest_frame = packet
                        slot.frame_event.set()
                    bytes_window += len(packet) * len(active_slots)

                # Update host FPS / bandwidth stats
                frames_window += 1
                now = time.monotonic()
                elapsed = now - window_start
                if elapsed >= 0.75:
                    self.capture_fps = frames_window / elapsed
                    self.bandwidth_kbps = (bytes_window / 1024.0) / elapsed
                    frames_window = 0
                    bytes_window = 0
                    window_start = now

                # Throttled UI preview callback (~8-10 FPS max to keep Flet UI snappy)
                if self.on_preview_frame and (now - last_preview_push >= 0.11):
                    last_preview_push = now
                    try:
                        self.on_preview_frame(
                            jpeg_bytes,
                            {
                                "width": w,
                                "height": h,
                                "fps": self.capture_fps,
                                "bandwidth_kbps": self.bandwidth_kbps,
                                "viewers": len(active_slots),
                                "effective_resolution": self.effective_resolution,
                                "effective_fps": self.effective_fps,
                                "effective_quality": self.effective_quality,
                                "throttled": self.is_throttled,
                                "using_fallback": self.capture.using_fallback,
                            },
                        )
                    except Exception:
                        pass

                sleep_for = frame_interval - (time.monotonic() - tick_start)
                if sleep_for > 0.002:
                    await asyncio.sleep(sleep_for)
                else:
                    await asyncio.sleep(0.001)
        finally:
            self.capture.close_thread_local()
