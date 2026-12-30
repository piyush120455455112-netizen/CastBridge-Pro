"""
CastBridge Pro — Responsive Cross-Platform UI (main.py)

Single Flet 1.2.2+ codebase for Windows/macOS/Linux Desktop, Android Phones, and Web:
- Material 3 Dark Cyber-Studio theme with explicit #0B1120 backgrounds and expand=True layouts
- Responsive NavigationRail (width >= 860px) / NavigationBar (width < 860px)
- 4 Tabs:
  1. Share Screen (Host): 6-digit Room Code, 4-digit PIN, one-tap Copy URL, inline Base64 QR,
     multi-monitor & region switcher, adaptive quality/FPS/throttle, privacy blackout,
     .avi recording, remote control opt-in, and interactive live preview / whiteboard
  2. Watch & Control (Viewer): Host URL + PIN connect, live ft.Image viewport with
     Full-Screen Landscape mode, 1-tap Screenshot, .avi recording, FPS/Latency/Bitrate HUD,
     normalized Laser Pointer & Highlighter overlay, and Remote Slide/Media controls
  3. Quick File & Clipboard Drop: Two-way clipboard sync + 4 MB chunked LAN file/APK drop
     with live ProgressBar and received/shared file catalog
  4. Connected Devices & Security: Manual Approve New Viewer popup, connected clients list
     with Kick & Ban IP, banned IP manager, privacy/remote toggles, and security event log
"""

from __future__ import annotations

import asyncio
import base64
import io
import math
import os
import platform
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, unquote, urlparse

import flet as ft
import qrcode
from PIL import Image

from bridge_transfer import (
    BridgeTransferManager,
    ClipboardEntry,
    TransferProgress,
    format_bytes,
    get_app_storage_dir,
)
from session_guard import (
    ApprovalRequest,
    ClientSession,
    SessionGuard,
    detect_lan_ip,
    get_candidate_ips,
)
from stream_host import (
    FPS_OPTIONS,
    MSS_AVAILABLE,
    RESOLUTION_ORDER,
    CastBridgeHost,
    MonitorCaptureSource,
)
from stream_viewer import CastBridgeViewer

# ---------------------------------------------------------------------------
# Dark Cyber-Studio Palette
# ---------------------------------------------------------------------------

BG_ROOT = "#0B1120"
BG_RAIL = "#0F172A"
BG_CARD = "#111A2E"
BG_ELEVATED = "#17233C"
BG_STAGE = "#050912"
BORDER_SUBTLE = "#1E2F50"
BORDER_GLOW = "#00B4D8"

ACCENT_CYAN = "#00E5FF"
ACCENT_BLUE = "#3B82F6"
ACCENT_GREEN = "#10B981"
ACCENT_RED = "#FF3355"
ACCENT_AMBER = "#F59E0B"

TEXT_PRIMARY = "#F1F5F9"
TEXT_MUTED = "#94A3B8"
TEXT_DIM = "#64748B"

DESKTOP_BREAKPOINT = 860


def build_join_link(url: str, pin: str) -> str:
    """Build structured CastBridge instant-join URI carrying both LAN URL and PIN."""
    return f"castbridge://join?url={url.rstrip('/')}&pin={pin.strip()}"


def parse_join_payload(raw_text: str) -> tuple[Optional[str], Optional[str]]:
    """
    Parse a castbridge://join?url=...&pin=... URI, plain http(s):// URL,
    ws(s):// URL, or bare host[:port] string into (url, pin_or_none).
    """
    text = (raw_text or "").strip()
    if not text:
        return None, None

    # Handle castbridge://join?url=...&pin=...
    if text.lower().startswith("castbridge://"):
        parsed = urlparse(text)
        qs = parse_qs(parsed.query)
        raw_url = unquote((qs.get("url") or [""])[0]).strip()
        raw_pin = (qs.get("pin") or [""])[0].strip()
        pin = raw_pin if (len(raw_pin) == 4 and raw_pin.isdigit()) else None
        if raw_url:
            if "://" not in raw_url:
                raw_url = f"http://{raw_url}"
            return raw_url.rstrip("/"), pin
        return None, pin

    # Handle http(s):// or ws(s):// (optionally with ?pin=XXXX)
    if "://" in text:
        parsed = urlparse(text)
        if not parsed.hostname:
            return None, None
        qs = parse_qs(parsed.query)
        raw_pin = (qs.get("pin") or [""])[0].strip()
        pin = raw_pin if (len(raw_pin) == 4 and raw_pin.isdigit()) else None
        scheme = parsed.scheme.lower()
        host_fmt = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
        if parsed.port is not None:
            url = f"{scheme}://{host_fmt}:{parsed.port}"
        else:
            url = f"{scheme}://{host_fmt}"
        return url, pin

    # Bare host[:port]
    if any(ch.isspace() for ch in text):
        return None, None
    normalized = text if ":" in text else f"{text}:8765"
    return f"http://{normalized}", None


# ---------------------------------------------------------------------------
# Pure-Python + Pillow QR Code Decoder (zero C deps; Android APK safe)
# Supports ISO/IEC 18004 Versions 1-10, EC levels L/M/Q/H, Byte/Alnum/Numeric
# ---------------------------------------------------------------------------

# (total_codewords, ec_per_block, g1_blocks, g1_data_cw, g2_blocks, g2_data_cw)
# Key: (version, ec_level_char)
_QR_RS_TABLE: dict[tuple[int, str], tuple[int, int, int, int, int]] = {
    (1, "L"): (7, 1, 19, 0, 0), (1, "M"): (10, 1, 16, 0, 0), (1, "Q"): (13, 1, 13, 0, 0), (1, "H"): (17, 1, 9, 0, 0),
    (2, "L"): (10, 1, 34, 0, 0), (2, "M"): (16, 1, 28, 0, 0), (2, "Q"): (22, 1, 22, 0, 0), (2, "H"): (28, 1, 16, 0, 0),
    (3, "L"): (15, 1, 55, 0, 0), (3, "M"): (26, 1, 44, 0, 0), (3, "Q"): (18, 2, 17, 0, 0), (3, "H"): (22, 2, 13, 0, 0),
    (4, "L"): (20, 1, 80, 0, 0), (4, "M"): (18, 2, 32, 0, 0), (4, "Q"): (26, 2, 24, 0, 0), (4, "H"): (16, 4, 9, 0, 0),
    (5, "L"): (26, 1, 108, 0, 0), (5, "M"): (24, 2, 43, 0, 0), (5, "Q"): (18, 2, 15, 2, 16), (5, "H"): (22, 2, 11, 2, 12),
    (6, "L"): (18, 2, 68, 0, 0), (6, "M"): (16, 4, 27, 0, 0), (6, "Q"): (24, 4, 19, 0, 0), (6, "H"): (28, 4, 15, 0, 0),
    (7, "L"): (20, 2, 78, 0, 0), (7, "M"): (18, 4, 31, 0, 0), (7, "Q"): (18, 2, 14, 4, 15), (7, "H"): (26, 4, 13, 1, 14),
    (8, "L"): (24, 2, 97, 0, 0), (8, "M"): (22, 2, 38, 2, 39), (8, "Q"): (22, 4, 18, 2, 19), (8, "H"): (26, 4, 14, 2, 15),
    (9, "L"): (30, 2, 116, 0, 0), (9, "M"): (22, 3, 36, 2, 37), (9, "Q"): (20, 4, 16, 4, 17), (9, "H"): (24, 4, 12, 4, 13),
    (10, "L"): (18, 2, 68, 2, 69), (10, "M"): (26, 4, 43, 1, 44), (10, "Q"): (24, 6, 19, 2, 20), (10, "H"): (28, 6, 15, 2, 16),
}

_QR_ALIGN_CENTERS: dict[int, list[int]] = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30],
    6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50],
}

_QR_EC_MAP = {0: "M", 1: "L", 2: "H", 3: "Q"}
_ALNUM_CHARS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"

# Precompute GF(256) exp/log tables for QR primitive polynomial 0x11D
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_v = 1
for _i in range(255):
    _GF_EXP[_i] = _v
    _GF_LOG[_v] = _i
    _v <<= 1
    if _v & 0x100:
        _v ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    return 0 if (a == 0 or b == 0) else _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _gf_inv(a: int) -> int:
    return _GF_EXP[255 - _GF_LOG[a]]


def _rs_correct_block(block: list[int], ec_count: int) -> Optional[list[int]]:
    """Correct Reed-Solomon errors in-place over GF(256); returns data slice or None."""
    n = len(block)
    synd = [0] * ec_count
    has_err = False
    for i in range(ec_count):
        s = 0
        for byte in block:
            s = _gf_mul(s, _GF_EXP[i]) ^ byte
        synd[i] = s
        if s != 0:
            has_err = True
    if not has_err:
        return block[:-ec_count]

    # Berlekamp-Massey to find error locator polynomial C(x)
    c = [1]
    b = [1]
    l_len = 0
    m = 1
    bb = 1
    for r in range(ec_count):
        d = synd[r]
        for i in range(1, l_len + 1):
            if i < len(c):
                d ^= _gf_mul(c[i], synd[r - i])
        if d == 0:
            m += 1
        else:
            t = list(c)
            coef = _gf_mul(d, _gf_inv(bb))
            pad = [0] * m + [_gf_mul(coef, x) for x in b]
            if len(pad) > len(c):
                c.extend([0] * (len(pad) - len(c)))
            for i in range(len(pad)):
                c[i] ^= pad[i]
            if 2 * l_len <= r:
                l_len = r + 1 - l_len
                b = t
                bb = d
                m = 1
            else:
                m += 1

    if l_len > ec_count // 2:
        return None

    # Chien search for error positions
    err_pos: list[int] = []
    for i in range(n):
        x_inv = _GF_EXP[(255 - i) % 255] if i > 0 else 1
        val = 0
        xp = 1
        for coeff in c:
            val ^= _gf_mul(coeff, xp)
            xp = _gf_mul(xp, x_inv)
        if val == 0:
            err_pos.append(n - 1 - i)
    if len(err_pos) != l_len:
        return None

    # Error evaluator polynomial Omega(x) = S(x)*C(x) mod x^ec_count
    omega = [0] * ec_count
    for i in range(ec_count):
        for j in range(min(i + 1, len(c))):
            omega[i] ^= _gf_mul(synd[i - j], c[j])

    # Forney algorithm
    corrected = list(block)
    for pos in err_pos:
        power = n - 1 - pos
        xi = _GF_EXP[power % 255]
        xi_inv = _gf_inv(xi)
        num = 0
        xp = 1
        for coeff in omega:
            num ^= _gf_mul(coeff, xp)
            xp = _gf_mul(xp, xi_inv)
        den = 0
        for j in range(1, len(c), 2):
            den ^= _gf_mul(c[j], _GF_EXP[((j - 1) * (255 - power)) % 255])
        if den == 0:
            return None
        corrected[pos] ^= _gf_mul(xi, _gf_mul(num, _gf_inv(den)))

    # Verify syndromes zeroed out
    for i in range(ec_count):
        s = 0
        for byte in corrected:
            s = _gf_mul(s, _GF_EXP[i]) ^ byte
        if s != 0:
            return None
    return corrected[:-ec_count]


def _bch_format_table() -> list[int]:
    """Generate all 32 valid 15-bit masked QR format information codewords."""
    out: list[int] = []
    gen = 0b10100110111
    for data in range(32):
        rem = data << 10
        for bit in range(14, 9, -1):
            if rem & (1 << bit):
                rem ^= gen << (bit - 10)
        out.append(((data << 10) | rem) ^ 0x5412)
    return out


_QR_FORMAT_TABLE = _bch_format_table()


def _otsu_threshold(gray: Image.Image) -> int:
    hist = gray.histogram()
    total = sum(hist)
    sum_all = sum(i * hist[i] for i in range(256))
    sum_bg = 0.0
    w_bg = 0
    best_var = -1.0
    best_t = 128
    for t in range(256):
        w_bg += hist[t]
        if w_bg == 0:
            continue
        w_fg = total - w_bg
        if w_fg == 0:
            break
        sum_bg += t * hist[t]
        m_bg = sum_bg / w_bg
        m_fg = (sum_all - sum_bg) / w_fg
        var = w_bg * w_fg * (m_bg - m_fg) ** 2
        if var > best_var:
            best_var = var
            best_t = t
    return best_t


def _is_finder_ratio(r0: int, r1: int, r2: int, r3: int, r4: int) -> bool:
    total = r0 + r1 + r2 + r3 + r4
    if total < 7:
        return False
    unit = total / 7.0
    tol = unit * 0.58
    return (
        abs(r0 - unit) <= tol
        and abs(r1 - unit) <= tol
        and abs(r2 - 3.0 * unit) <= tol * 1.45
        and abs(r3 - unit) <= tol
        and abs(r4 - unit) <= tol
    )


def _find_finder_centers(grid: list[bytearray], w: int, h: int) -> list[tuple[float, float, float]]:
    """Scan binary image for 1:1:3:1:1 finder patterns and cluster into 3 corner centers."""
    candidates: list[tuple[float, float, float]] = []
    step = 1 if max(w, h) <= 480 else 2
    for y in range(0, h, step):
        row = grid[y]
        runs: list[int] = []
        colors: list[int] = []
        cur_c = row[0]
        cur_len = 1
        for x in range(1, w):
            c = row[x]
            if c == cur_c:
                cur_len += 1
            else:
                runs.append(cur_len)
                colors.append(cur_c)
                cur_c = c
                cur_len = 1
        runs.append(cur_len)
        colors.append(cur_c)
        if len(runs) < 5:
            continue
        pos = 0
        for i in range(len(runs) - 4):
            if colors[i] == 1 and _is_finder_ratio(runs[i], runs[i + 1], runs[i + 2], runs[i + 3], runs[i + 4]):
                cx = pos + runs[i] + runs[i + 1] + runs[i + 2] * 0.5
                unit = (runs[i] + runs[i + 1] + runs[i + 2] + runs[i + 3] + runs[i + 4]) / 7.0
                ix = min(w - 1, max(0, int(round(cx))))
                # Verify vertical 1:1:3:1:1 cross-section at ix, y
                if grid[y][ix] == 1:
                    top = y
                    while top > 0 and grid[top - 1][ix] == 1:
                        top -= 1
                    bot = y
                    while bot < h - 1 and grid[bot + 1][ix] == 1:
                        bot += 1
                    vr2 = bot - top + 1
                    p = top - 1
                    while p >= 0 and grid[p][ix] == 0:
                        p -= 1
                    vr1 = (top - 1) - p
                    q = p
                    while q >= 0 and grid[q][ix] == 1:
                        q -= 1
                    vr0 = p - q
                    p2 = bot + 1
                    while p2 < h and grid[p2][ix] == 0:
                        p2 += 1
                    vr3 = p2 - (bot + 1)
                    q2 = p2
                    while q2 < h and grid[q2][ix] == 1:
                        q2 += 1
                    vr4 = q2 - p2
                    if _is_finder_ratio(vr0, vr1, vr2, vr3, vr4):
                        cy = (top + bot) * 0.5
                        vunit = (vr0 + vr1 + vr2 + vr3 + vr4) / 7.0
                        candidates.append((cx, cy, (unit + vunit) * 0.5))
            pos += runs[i]

    if not candidates:
        return []

    # Cluster nearby detections
    clusters: list[list[tuple[float, float, float]]] = []
    for cx, cy, u in candidates:
        placed = False
        for cl in clusters:
            mx = sum(p[0] for p in cl) / len(cl)
            my = sum(p[1] for p in cl) / len(cl)
            mu = sum(p[2] for p in cl) / len(cl)
            if math.hypot(cx - mx, cy - my) <= max(6.0, mu * 2.5):
                cl.append((cx, cy, u))
                placed = True
                break
        if not placed:
            clusters.append([(cx, cy, u)])

    # Rank clusters by hit count and pick best 3 forming a right-angle finder triangle
    centers = [
        (
            sum(p[0] for p in cl) / len(cl),
            sum(p[1] for p in cl) / len(cl),
            sum(p[2] for p in cl) / len(cl),
            len(cl),
        )
        for cl in clusters
    ]
    centers.sort(key=lambda c: c[3], reverse=True)
    top_c = centers[: min(8, len(centers))]
    if len(top_c) < 3:
        return []

    best_triple = None
    best_score = -1.0
    for i in range(len(top_c)):
        for j in range(i + 1, len(top_c)):
            for k in range(j + 1, len(top_c)):
                pts = [top_c[i], top_c[j], top_c[k]]
                # Find right-angle corner
                d01 = math.hypot(pts[0][0] - pts[1][0], pts[0][1] - pts[1][1])
                d02 = math.hypot(pts[0][0] - pts[2][0], pts[0][1] - pts[2][1])
                d12 = math.hypot(pts[1][0] - pts[2][0], pts[1][1] - pts[2][1])
                dists = sorted([d01, d02, d12])
                if dists[0] < 12.0:
                    continue
                ratio_leg = dists[1] / max(1e-6, dists[0])
                ratio_hyp = dists[2] / max(1e-6, dists[0] * math.sqrt(2.0))
                if ratio_leg > 1.35 or abs(ratio_hyp - 1.0) > 0.35:
                    continue
                hits = pts[0][3] + pts[1][3] + pts[2][3]
                geom_penalty = abs(ratio_leg - 1.0) + abs(ratio_hyp - 1.0)
                score = hits / (1.0 + geom_penalty * 2.0)
                if score > best_score:
                    best_score = score
                    best_triple = [(p[0], p[1], p[2]) for p in pts]
    return best_triple or []


def _order_finders(pts: list[tuple[float, float, float]]) -> tuple[tuple[float, float, float], ...]:
    """Order 3 finder centers into (TL, TR, BL) regardless of rotation."""
    d01 = math.hypot(pts[0][0] - pts[1][0], pts[0][1] - pts[1][1])
    d02 = math.hypot(pts[0][0] - pts[2][0], pts[0][1] - pts[2][1])
    d12 = math.hypot(pts[1][0] - pts[2][0], pts[1][1] - pts[2][1])
    if d12 >= d01 and d12 >= d02:
        tl, a, b = pts[0], pts[1], pts[2]
    elif d02 >= d01 and d02 >= d12:
        tl, a, b = pts[1], pts[0], pts[2]
    else:
        tl, a, b = pts[2], pts[0], pts[1]
    # In image coords (y downward), (TR - TL) x (BL - TL) > 0
    cross = (a[0] - tl[0]) * (b[1] - tl[1]) - (a[1] - tl[1]) * (b[0] - tl[0])
    if cross < 0:
        return tl, b, a
    return tl, a, b


def _mask_bit(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2 + (r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2 + (r * c) % 3) % 2) == 0
    return (((r + c) % 2 + (r * c) % 3) % 2) == 0


def _decode_qr_matrix(matrix: list[list[int]], version: int) -> Optional[str]:
    """Decode an NxN binary QR matrix (1=dark, 0=light) into text."""
    n = 4 * version + 17

    # Read primary format info (around TL) and secondary (BL + TR)
    f1 = 0
    tl_bits = (
        [(8, c) for c in (0, 1, 2, 3, 4, 5, 7, 8)]
        + [(r, 8) for r in (7, 5, 4, 3, 2, 1, 0)]
    )
    for r, c in tl_bits:
        f1 = (f1 << 1) | matrix[r][c]
    f2 = 0
    sec_bits = (
        [(n - 1 - i, 8) for i in range(7)]
        + [(8, n - 8 + i) for i in range(8)]
    )
    for r, c in sec_bits:
        f2 = (f2 << 1) | matrix[r][c]

    best_idx = -1
    best_dist = 99
    for cand in (f1, f2):
        for idx, code in enumerate(_QR_FORMAT_TABLE):
            dist = (cand ^ code).bit_count()
            if dist < best_dist:
                best_dist = dist
                best_idx = idx
    if best_idx < 0 or best_dist > 3:
        return None

    ec_level = _QR_EC_MAP[(best_idx >> 3) & 3]
    mask_id = best_idx & 7
    rs_info = _QR_RS_TABLE.get((version, ec_level))
    if rs_info is None:
        return None

    # Mark function modules so we only read data/EC codewords
    is_func = [[False] * n for _ in range(n)]
    for r in range(9):
        for c in range(9):
            is_func[r][c] = True
    for r in range(9):
        for c in range(n - 8, n):
            is_func[r][c] = True
    for r in range(n - 8, n):
        for c in range(9):
            is_func[r][c] = True
    for i in range(n):
        is_func[6][i] = True
        is_func[i][6] = True
    align = _QR_ALIGN_CENTERS.get(version, [])
    for ar in align:
        for ac in align:
            if (ar < 9 and ac < 9) or (ar < 9 and ac >= n - 8) or (ar >= n - 8 and ac < 9):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    is_func[ar + dr][ac + dc] = True
    if version >= 7:
        for r in range(6):
            for c in range(n - 11, n - 8):
                is_func[r][c] = True
                is_func[c][r] = True

    # Zig-zag codeword extraction
    bits: list[int] = []
    col = n - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(n - 1, -1, -1) if upward else range(n)
        for r in rows:
            for dc in (0, -1):
                c = col + dc
                if 0 <= c < n and not is_func[r][c]:
                    val = matrix[r][c]
                    if _mask_bit(mask_id, r, c):
                        val ^= 1
                    bits.append(val)
        col -= 2
        upward = not upward

    codewords = [
        int("".join("1" if b else "0" for b in bits[i : i + 8]), 2)
        for i in range(0, len(bits) - (len(bits) % 8), 8)
    ]

    ec_per_blk, g1_blk, g1_data, g2_blk, g2_data = rs_info
    total_blocks = g1_blk + g2_blk
    block_sizes = [g1_data] * g1_blk + [g2_data] * g2_blk
    total_needed = sum(block_sizes) + total_blocks * ec_per_blk
    if len(codewords) < total_needed:
        return None
    codewords = codewords[:total_needed]

    # De-interleave data & EC blocks
    blocks: list[list[int]] = [[] for _ in range(total_blocks)]
    idx = 0
    max_data = max(block_sizes)
    for pos in range(max_data):
        for b in range(total_blocks):
            if pos < block_sizes[b]:
                blocks[b].append(codewords[idx])
                idx += 1
    for pos in range(ec_per_blk):
        for b in range(total_blocks):
            blocks[b].append(codewords[idx])
            idx += 1

    data_bytes: list[int] = []
    for blk in blocks:
        corr = _rs_correct_block(blk, ec_per_blk)
        if corr is None:
            return None
        data_bytes.extend(corr)

    # Parse QR bitstream payload
    stream = "".join(f"{b:08b}" for b in data_bytes)
    p = 0
    out_bytes = bytearray()
    out_chars: list[str] = []
    while p + 4 <= len(stream):
        mode = int(stream[p : p + 4], 2)
        p += 4
        if mode == 0:  # Terminator
            break
        if mode == 7:  # ECI assignment skip
            if p + 8 > len(stream):
                break
            b0 = int(stream[p : p + 8], 2)
            p += 8 if (b0 & 0x80) == 0 else (16 if (b0 & 0xC0) == 0x80 else 24)
            continue
        if mode == 4:  # Byte mode
            cnt_bits = 8 if version <= 9 else 16
            if p + cnt_bits > len(stream):
                break
            length = int(stream[p : p + cnt_bits], 2)
            p += cnt_bits
            for _ in range(length):
                if p + 8 > len(stream):
                    break
                out_bytes.append(int(stream[p : p + 8], 2))
                p += 8
            if out_bytes:
                out_chars.append(out_bytes.decode("utf-8", errors="replace"))
                out_bytes.clear()
        elif mode == 2:  # Alphanumeric
            cnt_bits = 9 if version <= 9 else 11
            if p + cnt_bits > len(stream):
                break
            length = int(stream[p : p + cnt_bits], 2)
            p += cnt_bits
            for _ in range(length // 2):
                if p + 11 > len(stream):
                    break
                val = int(stream[p : p + 11], 2)
                p += 11
                out_chars.append(_ALNUM_CHARS[val // 45] + _ALNUM_CHARS[val % 45])
            if length & 1 and p + 6 <= len(stream):
                out_chars.append(_ALNUM_CHARS[int(stream[p : p + 6], 2)])
                p += 6
        elif mode == 1:  # Numeric
            cnt_bits = 10 if version <= 9 else 12
            if p + cnt_bits > len(stream):
                break
            length = int(stream[p : p + cnt_bits], 2)
            p += cnt_bits
            while length >= 3 and p + 10 <= len(stream):
                out_chars.append(f"{int(stream[p : p + 10], 2):03d}")
                p += 10
                length -= 3
            if length == 2 and p + 7 <= len(stream):
                out_chars.append(f"{int(stream[p : p + 7], 2):02d}")
                p += 7
            elif length == 1 and p + 4 <= len(stream):
                out_chars.append(f"{int(stream[p : p + 4], 2):01d}")
                p += 4
        else:
            break

    result = "".join(out_chars).strip()
    return result or None


def _sample_qr_matrix(
    grid: list[bytearray],
    w: int,
    h: int,
    tl: tuple[float, float, float],
    tr: tuple[float, float, float],
    bl: tuple[float, float, float],
    version: int,
) -> list[list[int]]:
    n = 4 * version + 17
    span = float(n - 7)
    vx_x = (tr[0] - tl[0]) / span
    vx_y = (tr[1] - tl[1]) / span
    vy_x = (bl[0] - tl[0]) / span
    vy_y = (bl[1] - tl[1]) / span

    matrix: list[list[int]] = [[0] * n for _ in range(n)]
    for r in range(n):
        dr = (r + 0.5) - 3.5
        for c in range(n):
            dc = (c + 0.5) - 3.5
            votes = 0
            for sr in (-0.18, 0.0, 0.18):
                for sc in (-0.18, 0.0, 0.18):
                    px = int(round(tl[0] + (dc + sc) * vx_x + (dr + sr) * vy_x))
                    py = int(round(tl[1] + (dc + sc) * vx_y + (dr + sr) * vy_y))
                    if 0 <= px < w and 0 <= py < h and grid[py][px]:
                        votes += 1
            matrix[r][c] = 1 if votes >= 5 else 0
    return matrix


def decode_qr_image(image_path: str | Path) -> Optional[str]:
    """
    Decode a QR code image file using pure Python + Pillow (zero C libraries).
    Works cleanly on desktop screenshots, saved QR PNGs, and clear phone photos.
    """
    img = Image.open(image_path).convert("L")
    max_dim = max(img.size)
    min_dim = min(img.size)
    if max_dim > 900:
        scale = 900.0 / max_dim
        img = img.resize((max(1, int(img.width * scale)), max(1, int(img.height * scale))), Image.Resampling.BILINEAR)
    elif min_dim < 240:
        scale = 240.0 / max(1, min_dim)
        img = img.resize((max(1, int(img.width * scale)), max(1, int(img.height * scale))), Image.Resampling.NEAREST)

    w, h = img.size
    raw = img.tobytes()
    thr = _otsu_threshold(img)

    for invert in (False, True):
        if not invert:
            grid = [bytearray(1 if raw[y * w + x] <= thr else 0 for x in range(w)) for y in range(h)]
        else:
            grid = [bytearray(1 if raw[y * w + x] > thr else 0 for x in range(w)) for y in range(h)]

        found = _find_finder_centers(grid, w, h)
        if len(found) != 3:
            continue
        tl, tr, bl = _order_finders(found)
        d_top = math.hypot(tr[0] - tl[0], tr[1] - tl[1])
        d_left = math.hypot(bl[0] - tl[0], bl[1] - tl[1])
        avg_mod = (tl[2] + tr[2] + bl[2]) / 3.0
        est_n = ((d_top + d_left) * 0.5) / max(1.0, avg_mod) + 7.0
        est_v = int(round((est_n - 17.0) / 4.0))

        tried: set[int] = set()
        for dv in (0, -1, 1, -2, 2):
            ver = est_v + dv
            if ver < 1 or ver > 10 or ver in tried:
                continue
            tried.add(ver)
            mat = _sample_qr_matrix(grid, w, h, tl, tr, bl, ver)
            decoded = _decode_qr_matrix(mat, ver)
            if decoded:
                return decoded
    return None
def generate_qr_base64(payload: str) -> str:
    """Generate a crisp inline PNG QR code encoded as a base64 string (pure Python)."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0B1120", back_color="#FFFFFF")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _make_stage_placeholder(icon: ft.IconData, title: str, subtitle: str) -> ft.Container:
    """Dark studio placeholder shown instead of an empty ft.Image (prevents Flet gray boxes)."""
    return ft.Container(
        bgcolor="#0F172A",
        alignment=ft.Alignment.CENTER,
        padding=20,
        content=ft.Column(
            controls=[
                ft.Icon(icon, size=44, color=TEXT_DIM),
                ft.Text(title, size=14, weight=ft.FontWeight.W_600, color=TEXT_MUTED),
                ft.Text(subtitle, size=12, color=TEXT_DIM, text_align=ft.TextAlign.CENTER),
            ],
            alignment=ft.MainAxisAlignment.CENTER,
            horizontal_alignment=ft.CrossAxisAlignment.CENTER,
            spacing=6,
            tight=True,
        ),
    )


def _jpeg_to_base64(jpeg_bytes: bytes) -> str:
    return base64.b64encode(jpeg_bytes).decode("ascii")


def _map_contain_coords(
    local_x: float,
    local_y: float,
    box_w: float,
    box_h: float,
    img_w: int,
    img_h: int,
) -> tuple[float, float]:
    """
    Map pointer coordinates inside a BoxFit.CONTAIN box to normalized [0, 1]
    coordinates on the actual video frame, accounting for letterboxing.
    """
    if box_w <= 1 or box_h <= 1:
        return 0.5, 0.5
    if img_w <= 0 or img_h <= 0:
        return min(1.0, max(0.0, local_x / box_w)), min(1.0, max(0.0, local_y / box_h))

    box_ar = box_w / box_h
    img_ar = img_w / img_h
    if box_ar > img_ar:
        render_h = box_h
        render_w = box_h * img_ar
        offset_x = (box_w - render_w) / 2.0
        offset_y = 0.0
    else:
        render_w = box_w
        render_h = box_w / img_ar
        offset_x = 0.0
        offset_y = (box_h - render_h) / 2.0

    nx = (local_x - offset_x) / max(1.0, render_w)
    ny = (local_y - offset_y) / max(1.0, render_h)
    return min(1.0, max(0.0, nx)), min(1.0, max(0.0, ny))


def _card(
    content: ft.Control,
    padding: int = 16,
    bgcolor: str = BG_CARD,
    border_color: str = BORDER_SUBTLE,
    expand: bool | int | None = None,
) -> ft.Container:
    return ft.Container(
        content=content,
        bgcolor=bgcolor,
        border=ft.Border.all(1, border_color),
        border_radius=16,
        padding=padding,
        expand=expand,
    )


def _pill(text: str, color: str = ACCENT_CYAN, bg_alpha: float = 0.14) -> ft.Container:
    return ft.Container(
        content=ft.Text(text, size=11, weight=ft.FontWeight.BOLD, color=color),
        bgcolor=ft.Colors.with_opacity(bg_alpha, color),
        border=ft.Border.all(1, ft.Colors.with_opacity(0.4, color)),
        border_radius=999,
        padding=ft.Padding.symmetric(horizontal=10, vertical=4),
    )


def _section_title(title: str, icon: ft.IconData, color: str = ACCENT_CYAN) -> ft.Row:
    return ft.Row(
        controls=[
            ft.Icon(icon, size=18, color=color),
            ft.Text(title, size=14, weight=ft.FontWeight.W_700, color=TEXT_PRIMARY),
        ],
        spacing=8,
    )


def _device_icon(device_type: str) -> ft.IconData:
    dt = (device_type or "").lower()
    if "android" in dt:
        return ft.Icons.PHONE_ANDROID
    if "ios" in dt or "iphone" in dt:
        return ft.Icons.PHONE_IPHONE
    if "desktop" in dt or "win" in dt or "mac" in dt or "linux" in dt:
        return ft.Icons.DESKTOP_WINDOWS
    return ft.Icons.LANGUAGE


def _file_icon_and_badge(filename: str) -> tuple[ft.IconData, str, str]:
    ext = Path(filename).suffix.lower()
    if ext == ".apk":
        return ft.Icons.ANDROID, "APK", ACCENT_GREEN
    if ext in (".mp4", ".avi", ".mkv", ".mov", ".webm", ".mjpeg"):
        return ft.Icons.MOVIE, "VIDEO", ACCENT_BLUE
    if ext in (".png", ".jpg", ".jpeg", ".gif", ".webp"):
        return ft.Icons.CAMERA_ALT, "IMAGE", ACCENT_CYAN
    if ext in (".pdf", ".doc", ".docx", ".txt", ".md", ".pptx"):
        return ft.Icons.DESCRIPTION, "DOC", ACCENT_AMBER
    return ft.Icons.INSERT_DRIVE_FILE, "FILE", TEXT_MUTED


def _format_duration(seconds: float) -> str:
    s = int(max(0, seconds))
    m, sec = divmod(s, 60)
    h, m = divmod(m, 60)
    return f"{h:02d}:{m:02d}:{sec:02d}" if h else f"{m:02d}:{sec:02d}"


def _open_folder_best_effort(folder: Path) -> bool:
    """Open a local directory in the OS file manager on desktop."""
    try:
        folder.mkdir(parents=True, exist_ok=True)
        if sys.platform == "win32":
            os.startfile(str(folder))  # type: ignore[attr-defined]
            return True
        import subprocess

        if sys.platform == "darwin":
            subprocess.Popen(["open", str(folder)])
            return True
        subprocess.Popen(["xdg-open", str(folder)])
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Main CastBridge Pro Application Controller
# ---------------------------------------------------------------------------


class CastBridgeApp:
    def __init__(self, page: ft.Page) -> None:
        self.page = page
        self._closed = False
        self._active_tab = 0
        self._is_desktop_layout = True
        self._viewer_fullscreen = False
        self._current_dialog: Optional[ft.AlertDialog] = None
        self._pending_dialog_req_id: Optional[str] = None

        # Core services
        self.guard = SessionGuard()
        self.transfer = BridgeTransferManager()
        self.host = CastBridgeHost(guard=self.guard, transfer=self.transfer)
        self.viewer = CastBridgeViewer(transfer=self.transfer)

        # Flet 1.2.2 auto-registers Service subclasses with the active page context.
        self.clipboard = ft.Clipboard()
        self.file_picker = ft.FilePicker()

        # Annotation tool states
        self._host_ann_mode = "laser"  # "off" | "laser" | "draw"
        self._host_ann_color = "cyan"
        self._host_stroke_id = ""
        self._host_box_size = (640.0, 360.0)
        self._host_img_size = (1280, 720)

        self._viewer_ann_mode = "off"  # "off" | "laser" | "draw"
        self._viewer_ann_color = "red"
        self._viewer_stroke_id = ""
        self._viewer_box_size = (640.0, 360.0)
        self._viewer_img_size = (1280, 720)

        # Determine initial device label
        if self.page.web:
            self._device_label = "Web Client"
            self._device_type_hint = "Web Browser"
        elif self.page.platform == ft.PagePlatform.ANDROID:
            self._device_label = "Android Device"
            self._device_type_hint = "Android"
        elif self.page.platform == ft.PagePlatform.IOS:
            self._device_label = "iOS Device"
            self._device_type_hint = "iOS"
        else:
            self._device_label = platform.node() or "Desktop PC"
            self._device_type_hint = "Desktop"

        # Configure page theme & window
        self._configure_page()

        # Build reusable UI controls and all 4 tab views
        self._build_controls()
        self._build_tabs()
        self._build_shell()

        # Wire backend callbacks cleanly
        self._wire_callbacks()

        # Initial data sync
        self._refresh_host_identity()
        self._refresh_monitor_dropdown()
        self._refresh_security_view()
        self._refresh_bridge_view()
        self._update_layout_for_width(self._effective_width())

        # Start periodic lightweight telemetry refresher (1 Hz)
        self.page.run_task(self._ui_heartbeat_loop)

    def _is_desktop_os(self) -> bool:
        return (not self.page.web) and self.page.platform in (
            ft.PagePlatform.WINDOWS,
            ft.PagePlatform.MACOS,
            ft.PagePlatform.LINUX,
            None,
        )

    def _configure_page(self) -> None:
        self.page.title = "CastBridge Pro"
        self.page.bgcolor = BG_ROOT
        self.page.padding = 0
        self.page.spacing = 0
        self.page.theme_mode = ft.ThemeMode.DARK
        dark_theme = ft.Theme(
            color_scheme_seed=ACCENT_CYAN,
            use_material3=True,
            scaffold_bgcolor=BG_ROOT,
        )
        self.page.theme = dark_theme
        self.page.dark_theme = dark_theme

        if self._is_desktop_os():
            try:
                self.page.window.width = 1220
                self.page.window.height = 800
                self.page.window.min_width = 420
                self.page.window.min_height = 600
            except Exception:
                pass

        self.page.on_resize = self._on_page_resize
        self.page.on_close = self._on_page_close

    def _effective_width(self) -> float:
        if self.page.width is not None and self.page.width > 0:
            return float(self.page.width)
        if self.page.platform in (ft.PagePlatform.ANDROID, ft.PagePlatform.IOS):
            return 420.0
        return 1220.0

    def _safe_update(self) -> None:
        if self._closed:
            return
        try:
            self.page.update()
        except Exception:
            pass

    def _safe_control_update(self, ctrl: ft.Control) -> None:
        if self._closed:
            return
        try:
            ctrl.update()
        except Exception:
            pass

    def _toast(self, message: str, color: str = ACCENT_CYAN) -> None:
        if self._closed:
            return
        try:
            sb = ft.SnackBar(
                content=ft.Text(message, color=TEXT_PRIMARY, size=13),
                bgcolor=BG_ELEVATED,
                behavior=ft.SnackBarBehavior.FLOATING,
                duration=2500,
                show_close_icon=True,
                close_icon_color=color,
            )
            self.page.show_dialog(sb)
        except Exception:
            pass

    def _show_modal(self, dlg: ft.AlertDialog) -> None:
        if self._closed:
            return
        self._current_dialog = dlg
        try:
            self.page.show_dialog(dlg)
        except Exception:
            pass

    def _close_modal(self, dlg: Optional[ft.AlertDialog] = None) -> None:
        if self._closed:
            return
        try:
            if dlg is None or dlg is self._current_dialog:
                self.page.pop_dialog()
                self._current_dialog = None
            else:
                dlg.open = False
                self._safe_update()
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Control construction
    # ------------------------------------------------------------------

    def _stage_height(self) -> float:
        """Explicit viewport height: 340px on desktop, 220px on mobile (avoids Flet gray boxes)."""
        if self._viewer_fullscreen and self._active_tab == 1:
            h = float(self.page.height or 720.0)
            return max(340.0, h - 180.0)
        return 340.0 if self._effective_width() >= DESKTOP_BREAKPOINT else 220.0

    def _build_controls(self) -> None:
        stage_h = self._stage_height()

        # ---- Tab 1: Host Controls ----
        self.host_status_pill = _pill("OFFLINE", TEXT_MUTED)
        self.host_mode_pill = _pill(
            "DESKTOP MSS" if MSS_AVAILABLE else "WHITEBOARD MODE",
            ACCENT_CYAN if MSS_AVAILABLE else ACCENT_AMBER,
        )
        self.host_room_code_text = ft.Text(
            self.guard.formatted_room_code(),
            size=34,
            weight=ft.FontWeight.W_800,
            color=ACCENT_CYAN,
        )
        self.host_pin_input = ft.TextField(
            label="4-Digit Security PIN",
            value=self.guard.pin,
            max_length=4,
            width=155,
            keyboard_type=ft.KeyboardType.NUMBER,
            bgcolor=BG_ROOT,
            border_color=BORDER_SUBTLE,
            focused_border_color=ACCENT_CYAN,
            color=TEXT_PRIMARY,
            dense=True,
            text_style=ft.TextStyle(size=18, weight=ft.FontWeight.BOLD, letter_spacing=4),
        )
        self.host_url_text = ft.Text(
            self.host.lan_url,
            size=14,
            weight=ft.FontWeight.W_600,
            color=ACCENT_CYAN,
            selectable=True,
        )
        self.host_alt_ips_text = ft.Text("", size=11, color=TEXT_DIM)
        initial_join_link = build_join_link(self.host.lan_url, self.guard.pin)
        self.copy_url_btn = ft.Button(
            content="Copy URL",
            icon=ft.Icons.CONTENT_COPY,
            bgcolor=BG_ELEVATED,
            color=ACCENT_CYAN,
            action=ft.CopyToClipboard(self.host.lan_url),
            on_click=lambda e: self._toast(f"Copied {self.host.lan_url}", ACCENT_CYAN),
        )
        self.copy_join_btn = ft.Button(
            content="Copy Join Link",
            icon=ft.Icons.LINK,
            bgcolor=BG_ELEVATED,
            color=ACCENT_GREEN,
            action=ft.CopyToClipboard(initial_join_link),
            on_click=lambda e: self._toast(
                f"Copied auto-PIN join link for {self.host.lan_url}", ACCENT_GREEN
            ),
        )
        self.host_qr_image = ft.Image(
            src=generate_qr_base64(initial_join_link),
            width=168,
            height=168,
            fit=ft.BoxFit.CONTAIN,
        )
        self.guide_option_a_text = ft.Text("", size=12, color=TEXT_PRIMARY, selectable=True)
        self.guide_option_b_text = ft.Text("", size=12, color=TEXT_PRIMARY, selectable=True)

        self.start_host_btn = ft.FilledButton(
            content="Start Hosting",
            icon=ft.Icons.SCREEN_SHARE,
            bgcolor=ACCENT_CYAN,
            color="#06101F",
            on_click=lambda e: self.page.run_task(self._toggle_host_server),
        )
        self.blackout_btn = ft.OutlinedButton(
            content="Privacy Blackout",
            icon=ft.Icons.VISIBILITY_OFF,
            style=ft.ButtonStyle(color=ACCENT_AMBER, side=ft.BorderSide(1, ACCENT_AMBER)),
            on_click=self._toggle_blackout,
        )
        self.host_record_btn = ft.OutlinedButton(
            content="Record (.avi)",
            icon=ft.Icons.FIBER_MANUAL_RECORD,
            style=ft.ButtonStyle(color=ACCENT_RED, side=ft.BorderSide(1, ft.Colors.with_opacity(0.6, ACCENT_RED))),
            on_click=self._toggle_host_recording,
        )
        self.host_rec_label = ft.Text("", size=11, color=ACCENT_RED, weight=ft.FontWeight.W_600)

        self.monitor_dropdown = ft.Dropdown(
            label="Capture Source / Monitor",
            expand=True,
            bgcolor=BG_ROOT,
            border_color=BORDER_SUBTLE,
            focused_border_color=ACCENT_CYAN,
            text_style=ft.TextStyle(color=TEXT_PRIMARY, size=13),
            options=[],
            on_select=self._on_monitor_selected,
        )
        self.res_dropdown = ft.Dropdown(
            label="Resolution",
            width=130,
            value=self.host.resolution_preset,
            bgcolor=BG_ROOT,
            border_color=BORDER_SUBTLE,
            text_style=ft.TextStyle(color=TEXT_PRIMARY, size=13),
            options=[ft.DropdownOption(key=r, text=r) for r in RESOLUTION_ORDER],
            on_select=self._on_res_selected,
        )
        self.fps_dropdown = ft.Dropdown(
            label="Frame Rate",
            width=125,
            value=str(self.host.target_fps),
            bgcolor=BG_ROOT,
            border_color=BORDER_SUBTLE,
            text_style=ft.TextStyle(color=TEXT_PRIMARY, size=13),
            options=[ft.DropdownOption(key=str(f), text=f"{f} FPS") for f in FPS_OPTIONS],
            on_select=self._on_fps_selected,
        )
        self.quality_label = ft.Text(f"JPEG Quality: {self.host.target_quality}%", size=12, color=TEXT_MUTED)
        self.quality_slider = ft.Slider(
            min=40,
            max=90,
            divisions=10,
            value=self.host.target_quality,
            active_color=ACCENT_CYAN,
            inactive_color=BORDER_SUBTLE,
            on_change=self._on_quality_changed,
        )
        self.throttle_switch = ft.Switch(
            label="Auto-Bandwidth Throttle (>150 ms)",
            value=self.host.auto_throttle,
            active_color=ACCENT_CYAN,
            on_change=self._on_throttle_toggled,
        )
        self.remote_ctrl_switch_host = ft.Switch(
            label="Allow Remote Slide/Media Control",
            value=self.guard.allow_remote_control,
            active_color=ACCENT_GREEN,
            on_change=self._on_remote_ctrl_toggled,
        )
        self.host_effective_text = ft.Text(
            "Target: 720p • 30 FPS • Q72%",
            size=12,
            color=TEXT_MUTED,
        )

        # Host interactive preview stage (explicit fixed height, dark placeholder until first frame)
        self._host_has_frame = False
        self.host_preview_placeholder = _make_stage_placeholder(
            ft.Icons.MONITOR,
            "Waiting for live video stream...",
            "Click Start Hosting above to begin streaming your screen or whiteboard.",
        )
        self.host_preview_image = ft.Image(
            src=generate_qr_base64(self.host.lan_url),
            fit=ft.BoxFit.CONTAIN,
            gapless_playback=True,
            height=stage_h,
        )
        self.host_preview_container = ft.Container(
            content=self.host_preview_placeholder,
            bgcolor="#0F172A",
            border_radius=12,
            border=ft.Border.all(1, BORDER_SUBTLE),
            height=stage_h,
            alignment=ft.Alignment.CENTER,
            clip_behavior=ft.ClipBehavior.HARD_EDGE,
        )
        self.host_preview_gesture = ft.GestureDetector(
            content=self.host_preview_container,
            drag_interval=25,
            on_tap_down=self._on_host_tap_down,
            on_pan_start=self._on_host_pan_start,
            on_pan_update=self._on_host_pan_update,
            on_pan_end=self._on_host_pan_end,
            on_size_change=self._on_host_stage_resize,
            height=stage_h,
        )
        self.host_tele_viewers = ft.Text("0 Viewers", size=12, color=ACCENT_GREEN, weight=ft.FontWeight.W_600)
        self.host_tele_fps = ft.Text("0.0 FPS", size=12, color=ACCENT_CYAN, weight=ft.FontWeight.W_600)
        self.host_tele_bw = ft.Text("0 KB/s", size=12, color=ACCENT_BLUE, weight=ft.FontWeight.W_600)
        self.host_ann_off_btn = self._mode_chip("Off", False, lambda e: self._set_host_ann_mode("off"))
        self.host_ann_laser_btn = self._mode_chip("Laser", True, lambda e: self._set_host_ann_mode("laser"), ACCENT_RED)
        self.host_ann_draw_btn = self._mode_chip("Draw", False, lambda e: self._set_host_ann_mode("draw"), ACCENT_CYAN)
        self.host_col_red_btn = self._mode_chip("Red", False, lambda e: self._set_host_ann_color("red"), ACCENT_RED)
        self.host_col_cyan_btn = self._mode_chip("Cyan", True, lambda e: self._set_host_ann_color("cyan"), ACCENT_CYAN)

        # ---- Tab 2: Viewer Controls ----
        self.viewer_host_input = ft.TextField(
            label="Host IP / URL",
            hint_text="e.g. 192.168.1.10:8765",
            value=f"{detect_lan_ip()}:8765",
            width=240,
            bgcolor=BG_ROOT,
            border_color=BORDER_SUBTLE,
            focused_border_color=ACCENT_CYAN,
            color=TEXT_PRIMARY,
            dense=True,
        )
        self.viewer_pin_input = ft.TextField(
            label="PIN",
            hint_text="4 digits",
            max_length=4,
            width=96,
            password=True,
            can_reveal_password=True,
            keyboard_type=ft.KeyboardType.NUMBER,
            bgcolor=BG_ROOT,
            border_color=BORDER_SUBTLE,
            focused_border_color=ACCENT_CYAN,
            color=TEXT_PRIMARY,
            dense=True,
        )
        self.viewer_name_input = ft.TextField(
            label="Device Name",
            value=self._device_label,
            width=165,
            bgcolor=BG_ROOT,
            border_color=BORDER_SUBTLE,
            focused_border_color=ACCENT_CYAN,
            color=TEXT_PRIMARY,
            dense=True,
        )
        self.viewer_connect_btn = ft.FilledButton(
            content="Connect",
            icon=ft.Icons.CAST_CONNECTED,
            bgcolor=ACCENT_CYAN,
            color="#06101F",
            on_click=lambda e: self.page.run_task(self._toggle_viewer_connection),
        )
        self.viewer_quick_join_btn = ft.OutlinedButton(
            content="Scan QR / Quick Join",
            icon=ft.Icons.QR_CODE_2,
            style=ft.ButtonStyle(color=ACCENT_GREEN, side=ft.BorderSide(1, ACCENT_GREEN)),
            on_click=self._open_quick_join_dialog,
        )
        self.viewer_status_pill = _pill("DISCONNECTED", TEXT_MUTED)
        self.viewer_status_msg = ft.Text("Enter Host IP and 4-digit PIN to watch live.", size=12, color=TEXT_MUTED)
        self.viewer_tele_fps = ft.Text("0.0 FPS", size=12, color=ACCENT_CYAN, weight=ft.FontWeight.W_600)
        self.viewer_tele_lat = ft.Text("-- ms", size=12, color=ACCENT_GREEN, weight=ft.FontWeight.W_600)
        self.viewer_tele_br = ft.Text("0 KB/s", size=12, color=ACCENT_BLUE, weight=ft.FontWeight.W_600)
        self.viewer_tele_res = ft.Text("--", size=12, color=TEXT_MUTED, weight=ft.FontWeight.W_600)

        self._viewer_has_frame = False
        self.viewer_placeholder = _make_stage_placeholder(
            ft.Icons.TV,
            "Waiting for live video stream...",
            "Enter the Host IP and 4-digit PIN above, then click Connect.",
        )
        self.viewer_image = ft.Image(
            src=generate_qr_base64(self.host.lan_url),
            fit=ft.BoxFit.CONTAIN,
            gapless_playback=True,
            height=stage_h,
        )
        self.viewer_stage_container = ft.Container(
            content=self.viewer_placeholder,
            bgcolor="#0F172A",
            border_radius=12,
            border=ft.Border.all(1, BORDER_SUBTLE),
            height=stage_h,
            alignment=ft.Alignment.CENTER,
            clip_behavior=ft.ClipBehavior.HARD_EDGE,
        )
        self.viewer_gesture = ft.GestureDetector(
            content=self.viewer_stage_container,
            drag_interval=25,
            on_tap_down=self._on_viewer_tap_down,
            on_pan_start=self._on_viewer_pan_start,
            on_pan_update=self._on_viewer_pan_update,
            on_pan_end=self._on_viewer_pan_end,
            on_size_change=self._on_viewer_stage_resize,
            height=stage_h,
        )

        self.viewer_ann_off_btn = self._mode_chip("Off", True, lambda e: self._set_viewer_ann_mode("off"))
        self.viewer_ann_laser_btn = self._mode_chip("Laser", False, lambda e: self._set_viewer_ann_mode("laser"), ACCENT_RED)
        self.viewer_ann_draw_btn = self._mode_chip("Draw", False, lambda e: self._set_viewer_ann_mode("draw"), ACCENT_CYAN)
        self.viewer_col_red_btn = self._mode_chip("Red", True, lambda e: self._set_viewer_ann_color("red"), ACCENT_RED)
        self.viewer_col_cyan_btn = self._mode_chip("Cyan", False, lambda e: self._set_viewer_ann_color("cyan"), ACCENT_CYAN)

        self.viewer_fs_btn = ft.OutlinedButton(
            content="Full Screen",
            icon=ft.Icons.FULLSCREEN,
            style=ft.ButtonStyle(color=TEXT_PRIMARY, side=ft.BorderSide(1, BORDER_SUBTLE)),
            on_click=self._toggle_viewer_fullscreen,
        )
        self.viewer_shot_btn = ft.OutlinedButton(
            content="Screenshot",
            icon=ft.Icons.CAMERA_ALT,
            style=ft.ButtonStyle(color=ACCENT_CYAN, side=ft.BorderSide(1, ft.Colors.with_opacity(0.5, ACCENT_CYAN))),
            on_click=self._save_viewer_screenshot,
        )
        self.viewer_record_btn = ft.OutlinedButton(
            content="Record (.avi)",
            icon=ft.Icons.FIBER_MANUAL_RECORD,
            style=ft.ButtonStyle(color=ACCENT_RED, side=ft.BorderSide(1, ft.Colors.with_opacity(0.5, ACCENT_RED))),
            on_click=self._toggle_viewer_recording,
        )
        self.viewer_rec_label = ft.Text("", size=11, color=ACCENT_RED, weight=ft.FontWeight.W_600)

        self.remote_perm_pill = _pill("LOCKED BY HOST", TEXT_MUTED)
        self.remote_btns: list[ft.OutlinedButton] = []
        for label, icon, action in [
            ("Prev Slide", ft.Icons.SKIP_PREVIOUS, "prev_slide"),
            ("Play / Pause", ft.Icons.PLAY_ARROW, "play_pause"),
            ("Next Slide", ft.Icons.SKIP_NEXT, "next_slide"),
            ("Vol -", ft.Icons.VOLUME_DOWN, "volume_down"),
            ("Vol +", ft.Icons.VOLUME_UP, "volume_up"),
        ]:
            btn = ft.OutlinedButton(
                content=label,
                icon=icon,
                disabled=True,
                style=ft.ButtonStyle(color=TEXT_PRIMARY, side=ft.BorderSide(1, BORDER_SUBTLE)),
                on_click=lambda e, act=action: self.page.run_task(self._send_remote_action, act),
            )
            self.remote_btns.append(btn)

        # ---- Tab 3: Clipboard & File Drop ----
        self.clip_input = ft.TextField(
            label="Text or link to push",
            hint_text="Paste URL, note, or code snippet...",
            multiline=True,
            min_lines=3,
            max_lines=6,
            bgcolor=BG_ROOT,
            border_color=BORDER_SUBTLE,
            focused_border_color=ACCENT_CYAN,
            color=TEXT_PRIMARY,
        )
        self.clip_history_col = ft.Column(spacing=8)

        self.transfer_status_text = ft.Text("No active transfers.", size=12, color=TEXT_MUTED)
        self.transfer_progress_bar = ft.ProgressBar(
            value=0,
            color=ACCENT_CYAN,
            bgcolor=BG_ROOT,
            bar_height=8,
            border_radius=6,
            visible=False,
        )
        self.transfer_folder_text = ft.Text(
            f"Folder: {self.transfer.storage_dir}",
            size=11,
            color=TEXT_DIM,
            selectable=True,
        )
        self.files_list_col = ft.Column(spacing=8)

        # ---- Tab 4: Devices & Security ----
        self.sec_approval_switch = ft.Switch(
            label="Manual Approve New Viewer",
            value=self.guard.require_approval,
            active_color=ACCENT_AMBER,
            on_change=self._on_approval_toggled,
        )
        self.sec_blackout_switch = ft.Switch(
            label="Privacy Blackout / Pause Screen",
            value=self.guard.blackout,
            active_color=ACCENT_AMBER,
            on_change=self._on_blackout_switch,
        )
        self.sec_remote_switch = ft.Switch(
            label="Allow Remote Slide/Media Control",
            value=self.guard.allow_remote_control,
            active_color=ACCENT_GREEN,
            on_change=self._on_remote_ctrl_toggled,
        )
        self.sec_summary_text = ft.Text("", size=12, color=TEXT_MUTED)
        self.pending_container = ft.Container(visible=False)
        self.pending_col = ft.Column(spacing=8)
        self.clients_col = ft.Column(spacing=8)
        self.banned_col = ft.Column(spacing=6)
        self.events_col = ft.Column(spacing=4)

        # Viewer connection bar container (hidden in full-screen mode)
        self.viewer_connect_card: Optional[ft.Container] = None
        self.viewer_header_row: Optional[ft.Row] = None

    def _mode_chip(
        self,
        label: str,
        active: bool,
        on_click: Any,
        color: str = ACCENT_CYAN,
    ) -> ft.Container:
        return ft.Container(
            content=ft.Text(label, size=12, weight=ft.FontWeight.W_600, color=color if active else TEXT_MUTED),
            bgcolor=ft.Colors.with_opacity(0.16, color) if active else BG_ELEVATED,
            border=ft.Border.all(1, color if active else BORDER_SUBTLE),
            border_radius=10,
            padding=ft.Padding.symmetric(horizontal=10, vertical=6),
            ink=True,
            on_click=on_click,
        )

    def _style_chip(self, chip: ft.Container, active: bool, color: str = ACCENT_CYAN) -> None:
        chip.bgcolor = ft.Colors.with_opacity(0.16, color) if active else BG_ELEVATED
        chip.border = ft.Border.all(1, color if active else BORDER_SUBTLE)
        if isinstance(chip.content, ft.Text):
            chip.content.color = color if active else TEXT_MUTED

    # ------------------------------------------------------------------
    # Build the 4 main tabs
    # ------------------------------------------------------------------

    def _build_tabs(self) -> None:
        # TAB 1: Share Screen (Host)
        room_left = ft.Column(
            controls=[
                _section_title("Room Identity & Quick Join", ft.Icons.QR_CODE_2, ACCENT_CYAN),
                ft.Row(
                    controls=[
                        ft.Column(
                            controls=[
                                ft.Text("ROOM CODE", size=11, color=TEXT_DIM, weight=ft.FontWeight.W_700),
                                self.host_room_code_text,
                            ],
                            spacing=0,
                        ),
                        ft.IconButton(
                            icon=ft.Icons.REFRESH,
                            icon_color=ACCENT_CYAN,
                            tooltip="Rotate 6-digit Room Code",
                            on_click=lambda e: self._rotate_room_code(),
                        ),
                    ],
                    alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                ),
                ft.Row(
                    controls=[
                        self.host_pin_input,
                        ft.FilledButton(
                            content="Apply PIN",
                            bgcolor=BG_ELEVATED,
                            color=ACCENT_CYAN,
                            on_click=self._apply_custom_pin,
                        ),
                        ft.IconButton(
                            icon=ft.Icons.KEY,
                            icon_color=ACCENT_AMBER,
                            tooltip="Randomize 4-digit PIN",
                            on_click=self._randomize_pin,
                        ),
                    ],
                    wrap=True,
                    spacing=8,
                    vertical_alignment=ft.CrossAxisAlignment.CENTER,
                ),
                ft.Container(
                    content=ft.Row(
                        controls=[
                            ft.Icon(ft.Icons.WIFI, size=18, color=ACCENT_CYAN),
                            ft.Column(
                                controls=[
                                    self.host_url_text,
                                    self.host_alt_ips_text,
                                ],
                                spacing=1,
                                expand=True,
                            ),
                            ft.Row(
                                controls=[self.copy_url_btn, self.copy_join_btn],
                                spacing=6,
                                wrap=True,
                            ),
                            ft.IconButton(
                                icon=ft.Icons.REFRESH,
                                icon_color=TEXT_MUTED,
                                tooltip="Re-detect Wi-Fi LAN IP",
                                on_click=lambda e: self._refresh_host_identity(),
                            ),
                        ],
                        spacing=10,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    bgcolor=BG_ROOT,
                    border=ft.Border.all(1, BORDER_SUBTLE),
                    border_radius=12,
                    padding=ft.Padding.symmetric(horizontal=12, vertical=8),
                ),
            ],
            spacing=12,
        )

        qr_box = ft.Container(
            content=ft.Column(
                controls=[
                    ft.Container(
                        content=self.host_qr_image,
                        bgcolor="#FFFFFF",
                        border_radius=14,
                        padding=10,
                    ),
                    ft.Text("Scan QR (Auto-PIN Join)", size=11, color=TEXT_MUTED, weight=ft.FontWeight.W_600),
                ],
                horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                spacing=6,
            ),
            alignment=ft.Alignment.CENTER,
        )

        pairing_guide_card = ft.Container(
            bgcolor="#0F172A",
            border=ft.Border.all(1, BORDER_GLOW),
            border_radius=14,
            padding=14,
            content=ft.Column(
                controls=[
                    _section_title("How to Connect Smart TV / Phone", ft.Icons.TV, ACCENT_CYAN),
                    ft.Container(
                        bgcolor=BG_CARD,
                        border=ft.Border.all(1, BORDER_SUBTLE),
                        border_radius=10,
                        padding=10,
                        content=ft.Column(
                            controls=[
                                ft.Text(
                                    "Option A (Smart TV / iPhone / Any Browser — Zero Install):",
                                    size=12,
                                    weight=ft.FontWeight.W_700,
                                    color=ACCENT_CYAN,
                                ),
                                self.guide_option_a_text,
                            ],
                            spacing=3,
                        ),
                    ),
                    ft.Container(
                        bgcolor=BG_CARD,
                        border=ft.Border.all(1, BORDER_SUBTLE),
                        border_radius=10,
                        padding=10,
                        content=ft.Column(
                            controls=[
                                ft.Text(
                                    "Option B (Android App):",
                                    size=12,
                                    weight=ft.FontWeight.W_700,
                                    color=ACCENT_GREEN,
                                ),
                                self.guide_option_b_text,
                            ],
                            spacing=3,
                        ),
                    ),
                ],
                spacing=8,
            ),
        )

        room_card = _card(
            ft.Column(
                controls=[
                    ft.ResponsiveRow(
                        controls=[
                            ft.Container(content=room_left, col={"xs": 12, "md": 8}),
                            ft.Container(content=qr_box, col={"xs": 12, "md": 4}, alignment=ft.Alignment.CENTER),
                        ],
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        run_spacing=12,
                    ),
                    pairing_guide_card,
                ],
                spacing=14,
            )
        )

        controls_card = _card(
            ft.Column(
                controls=[
                    _section_title("Broadcast Controls & Adaptive Quality", ft.Icons.TUNE, ACCENT_BLUE),
                    ft.Row(
                        controls=[
                            self.start_host_btn,
                            self.blackout_btn,
                            self.host_record_btn,
                            self.host_rec_label,
                        ],
                        wrap=True,
                        spacing=10,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    ft.Row(
                        controls=[
                            self.monitor_dropdown,
                            ft.IconButton(
                                icon=ft.Icons.CROP_FREE,
                                icon_color=ACCENT_CYAN,
                                tooltip="Custom Window / Region Coordinates",
                                on_click=self._open_custom_region_dialog,
                            ),
                            ft.IconButton(
                                icon=ft.Icons.REFRESH,
                                icon_color=TEXT_MUTED,
                                tooltip="Refresh Monitor List",
                                on_click=lambda e: self._refresh_monitor_dropdown(notify=True),
                            ),
                        ],
                        spacing=6,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    ft.Row(
                        controls=[
                            self.res_dropdown,
                            self.fps_dropdown,
                            ft.Column(
                                controls=[self.quality_label, self.quality_slider],
                                spacing=0,
                                width=240,
                            ),
                        ],
                        wrap=True,
                        spacing=12,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                    ft.Row(
                        controls=[
                            self.throttle_switch,
                            self.remote_ctrl_switch_host,
                        ],
                        wrap=True,
                        spacing=20,
                    ),
                    self.host_effective_text,
                ],
                spacing=12,
            )
        )

        host_preview_card = _card(
            ft.Column(
                controls=[
                    ft.Row(
                        controls=[
                            _section_title("Live Broadcast Preview & Whiteboard", ft.Icons.MONITOR, ACCENT_GREEN),
                            ft.Row(
                                controls=[
                                    self.host_tele_viewers,
                                    ft.Text("•", color=TEXT_DIM),
                                    self.host_tele_fps,
                                    ft.Text("•", color=TEXT_DIM),
                                    self.host_tele_bw,
                                ],
                                spacing=8,
                            ),
                        ],
                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                        wrap=True,
                    ),
                    self.host_preview_gesture,
                    ft.Row(
                        controls=[
                            ft.Text("Annotate:", size=12, color=TEXT_MUTED),
                            self.host_ann_off_btn,
                            self.host_ann_laser_btn,
                            self.host_ann_draw_btn,
                            ft.VerticalDivider(width=1, color=BORDER_SUBTLE),
                            self.host_col_red_btn,
                            self.host_col_cyan_btn,
                            ft.OutlinedButton(
                                content="Clear Annotations",
                                icon=ft.Icons.DELETE_SWEEP,
                                style=ft.ButtonStyle(color=TEXT_PRIMARY, side=ft.BorderSide(1, BORDER_SUBTLE)),
                                on_click=lambda e: self.host.clear_annotations(),
                            ),
                        ],
                        wrap=True,
                        spacing=8,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                ],
                spacing=10,
            )
        )

        self.tab_host = ft.Container(
            bgcolor=BG_ROOT,
            expand=True,
            padding=16,
            content=ft.ListView(
                expand=True,
                spacing=14,
                controls=[
                    ft.Row(
                        controls=[
                            ft.Column(
                                controls=[
                                    ft.Text("Share Screen", size=22, weight=ft.FontWeight.W_800, color=TEXT_PRIMARY),
                                    ft.Text(
                                        "Zero-internet local Wi-Fi / Hotspot screen & whiteboard host",
                                        size=12,
                                        color=TEXT_MUTED,
                                    ),
                                ],
                                spacing=2,
                            ),
                            ft.Row(controls=[self.host_mode_pill, self.host_status_pill], spacing=8),
                        ],
                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                        wrap=True,
                    ),
                    room_card,
                    controls_card,
                    host_preview_card,
                ],
            ),
        )

        # TAB 2: Watch & Control (Viewer)
        self.viewer_header_row = ft.Row(
            controls=[
                ft.Column(
                    controls=[
                        ft.Text("Watch & Control", size=22, weight=ft.FontWeight.W_800, color=TEXT_PRIMARY),
                        self.viewer_status_msg,
                    ],
                    spacing=2,
                ),
                self.viewer_status_pill,
            ],
            alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
            wrap=True,
        )

        self.viewer_connect_card = _card(
            ft.Row(
                controls=[
                    self.viewer_host_input,
                    self.viewer_pin_input,
                    self.viewer_name_input,
                    self.viewer_connect_btn,
                    self.viewer_quick_join_btn,
                ],
                wrap=True,
                spacing=10,
                vertical_alignment=ft.CrossAxisAlignment.CENTER,
            ),
            padding=12,
        )

        viewer_hud = ft.Row(
            controls=[
                ft.Row(
                    controls=[
                        ft.Icon(ft.Icons.SPEED, size=16, color=ACCENT_CYAN),
                        self.viewer_tele_fps,
                        ft.Text("•", color=TEXT_DIM),
                        self.viewer_tele_lat,
                        ft.Text("•", color=TEXT_DIM),
                        self.viewer_tele_br,
                        ft.Text("•", color=TEXT_DIM),
                        self.viewer_tele_res,
                    ],
                    spacing=8,
                    wrap=True,
                ),
                ft.Row(
                    controls=[self.viewer_rec_label, self.viewer_shot_btn, self.viewer_record_btn, self.viewer_fs_btn],
                    spacing=8,
                    wrap=True,
                ),
            ],
            alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
            wrap=True,
        )

        viewer_tools = ft.Row(
            controls=[
                ft.Text("Pointer:", size=12, color=TEXT_MUTED),
                self.viewer_ann_off_btn,
                self.viewer_ann_laser_btn,
                self.viewer_ann_draw_btn,
                self.viewer_col_red_btn,
                self.viewer_col_cyan_btn,
                ft.OutlinedButton(
                    content="Clear",
                    icon=ft.Icons.CLEAR,
                    style=ft.ButtonStyle(color=TEXT_PRIMARY, side=ft.BorderSide(1, BORDER_SUBTLE)),
                    on_click=lambda e: self.page.run_task(self.viewer.send_clear_annotations),
                ),
            ],
            wrap=True,
            spacing=6,
            vertical_alignment=ft.CrossAxisAlignment.CENTER,
        )

        remote_card = _card(
            ft.Column(
                controls=[
                    ft.Row(
                        controls=[
                            _section_title("Remote Presentation & Media Control", ft.Icons.SETTINGS_REMOTE, ACCENT_GREEN),
                            self.remote_perm_pill,
                        ],
                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                        wrap=True,
                    ),
                    ft.Row(controls=self.remote_btns, wrap=True, spacing=8),
                ],
                spacing=10,
            ),
            padding=12,
        )

        self.tab_viewer = ft.Container(
            bgcolor=BG_ROOT,
            expand=True,
            padding=16,
            content=ft.ListView(
                expand=True,
                spacing=12,
                controls=[
                    self.viewer_header_row,
                    self.viewer_connect_card,
                    _card(
                        ft.Column(
                            spacing=10,
                            controls=[
                                viewer_hud,
                                self.viewer_gesture,
                                viewer_tools,
                            ],
                        ),
                        padding=12,
                    ),
                    remote_card,
                ],
            ),
        )

        # TAB 3: Quick File & Clipboard Drop
        clip_card = _card(
            ft.Column(
                controls=[
                    _section_title("Live Two-Way Clipboard Sync", ft.Icons.CONTENT_PASTE, ACCENT_CYAN),
                    self.clip_input,
                    ft.Row(
                        controls=[
                            ft.OutlinedButton(
                                content="Pull My Clipboard",
                                icon=ft.Icons.CONTENT_PASTE,
                                style=ft.ButtonStyle(color=TEXT_PRIMARY, side=ft.BorderSide(1, BORDER_SUBTLE)),
                                on_click=lambda e: self.page.run_task(self._pull_local_clipboard),
                            ),
                            ft.FilledButton(
                                content="Push to Peer(s)",
                                icon=ft.Icons.SEND,
                                bgcolor=ACCENT_CYAN,
                                color="#06101F",
                                on_click=lambda e: self.page.run_task(self._push_clipboard_text),
                            ),
                            ft.TextButton(
                                content="Clear History",
                                on_click=lambda e: (self.transfer.clear_clipboard_history(), self._refresh_bridge_view()),
                            ),
                        ],
                        wrap=True,
                        spacing=8,
                    ),
                    ft.Divider(height=1, color=BORDER_SUBTLE),
                    ft.Text("Synced Clipboard History", size=12, color=TEXT_MUTED, weight=ft.FontWeight.W_600),
                    self.clip_history_col,
                ],
                spacing=10,
            )
        )

        file_card = _card(
            ft.Column(
                controls=[
                    ft.Row(
                        controls=[
                            _section_title("Instant LAN File & APK Drop (4 MB Chunks)", ft.Icons.FOLDER_SHARED, ACCENT_GREEN),
                            ft.Row(
                                controls=[
                                    ft.FilledButton(
                                        content="Send File / APK",
                                        icon=ft.Icons.UPLOAD_FILE,
                                        bgcolor=ACCENT_GREEN,
                                        color="#06101F",
                                        on_click=lambda e: self.page.run_task(self._pick_and_send_file),
                                    ),
                                    ft.OutlinedButton(
                                        content="Open Folder",
                                        icon=ft.Icons.FOLDER_OPEN,
                                        style=ft.ButtonStyle(color=TEXT_PRIMARY, side=ft.BorderSide(1, BORDER_SUBTLE)),
                                        on_click=self._open_transfers_folder,
                                    ),
                                    ft.IconButton(
                                        icon=ft.Icons.REFRESH,
                                        icon_color=ACCENT_CYAN,
                                        tooltip="Refresh File List",
                                        on_click=lambda e: self.page.run_task(self._refresh_files_action),
                                    ),
                                ],
                                wrap=True,
                                spacing=8,
                            ),
                        ],
                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                        wrap=True,
                    ),
                    self.transfer_folder_text,
                    self.transfer_progress_bar,
                    self.transfer_status_text,
                    ft.Divider(height=1, color=BORDER_SUBTLE),
                    self.files_list_col,
                ],
                spacing=10,
            )
        )

        self.tab_bridge = ft.Container(
            bgcolor=BG_ROOT,
            expand=True,
            padding=16,
            content=ft.ListView(
                expand=True,
                spacing=14,
                controls=[
                    ft.Column(
                        controls=[
                            ft.Text("Quick File & Clipboard Drop", size=22, weight=ft.FontWeight.W_800, color=TEXT_PRIMARY),
                            ft.Text(
                                "Zero-cable, zero-internet clipboard push and 4 MB chunked APK/video/document sharing",
                                size=12,
                                color=TEXT_MUTED,
                            ),
                        ],
                        spacing=2,
                    ),
                    clip_card,
                    file_card,
                ],
            ),
        )

        # TAB 4: Connected Devices & Security
        sec_card = _card(
            ft.Column(
                controls=[
                    _section_title("Zero-Trust Room Security & Session Guard", ft.Icons.SHIELD, ACCENT_CYAN),
                    ft.Row(
                        controls=[
                            self.sec_approval_switch,
                            self.sec_blackout_switch,
                            self.sec_remote_switch,
                        ],
                        wrap=True,
                        spacing=20,
                    ),
                    self.sec_summary_text,
                    ft.Row(
                        controls=[
                            ft.OutlinedButton(
                                content="Rotate Room Code",
                                icon=ft.Icons.REFRESH,
                                style=ft.ButtonStyle(color=ACCENT_CYAN, side=ft.BorderSide(1, ft.Colors.with_opacity(0.4, ACCENT_CYAN))),
                                on_click=lambda e: self._rotate_room_code(),
                            ),
                            ft.OutlinedButton(
                                content="Randomize PIN",
                                icon=ft.Icons.KEY,
                                style=ft.ButtonStyle(color=ACCENT_AMBER, side=ft.BorderSide(1, ft.Colors.with_opacity(0.4, ACCENT_AMBER))),
                                on_click=self._randomize_pin,
                            ),
                            ft.OutlinedButton(
                                content="Clear All Bans",
                                icon=ft.Icons.LOCK_OPEN,
                                style=ft.ButtonStyle(color=TEXT_PRIMARY, side=ft.BorderSide(1, BORDER_SUBTLE)),
                                on_click=lambda e: (self.guard.clear_bans(), self._refresh_security_view(), self._toast("All IP bans cleared.")),
                            ),
                        ],
                        wrap=True,
                        spacing=8,
                    ),
                ],
                spacing=12,
            )
        )

        self.pending_container = _card(
            ft.Column(
                controls=[
                    _section_title("Pending Approval Requests", ft.Icons.WARNING_AMBER, ACCENT_AMBER),
                    self.pending_col,
                ],
                spacing=8,
            ),
            border_color=ACCENT_AMBER,
        )
        self.pending_container.visible = False

        clients_card = _card(
            ft.Column(
                controls=[
                    _section_title("Connected Devices", ft.Icons.ADMIN_PANEL_SETTINGS, ACCENT_GREEN),
                    self.clients_col,
                ],
                spacing=10,
            )
        )

        banned_card = _card(
            ft.Column(
                controls=[
                    _section_title("Banned IP Addresses", ft.Icons.BLOCK, ACCENT_RED),
                    self.banned_col,
                ],
                spacing=8,
            )
        )

        events_card = _card(
            ft.Column(
                controls=[
                    _section_title("Security & Session Event Log", ft.Icons.INFO_OUTLINE, ACCENT_BLUE),
                    self.events_col,
                ],
                spacing=6,
            )
        )

        self.tab_security = ft.Container(
            bgcolor=BG_ROOT,
            expand=True,
            padding=16,
            content=ft.ListView(
                expand=True,
                spacing=14,
                controls=[
                    ft.Column(
                        controls=[
                            ft.Text("Connected Devices & Security", size=22, weight=ft.FontWeight.W_800, color=TEXT_PRIMARY),
                            ft.Text(
                                "Challenge-response PIN guard, manual viewer approval, privacy blackout & IP ban manager",
                                size=12,
                                color=TEXT_MUTED,
                            ),
                        ],
                        spacing=2,
                    ),
                    sec_card,
                    self.pending_container,
                    clients_card,
                    banned_card,
                    events_card,
                ],
            ),
        )

        self._tabs = [self.tab_host, self.tab_viewer, self.tab_bridge, self.tab_security]

    # ------------------------------------------------------------------
    # Responsive Navigation Shell (NavigationRail >= 860 / NavigationBar < 860)
    # ------------------------------------------------------------------

    def _build_shell(self) -> None:
        self.nav_rail = ft.NavigationRail(
            selected_index=self._active_tab,
            label_type=ft.NavigationRailLabelType.ALL,
            bgcolor=BG_RAIL,
            indicator_color=ft.Colors.with_opacity(0.2, ACCENT_CYAN),
            min_width=88,
            min_extended_width=200,
            leading=ft.Container(
                padding=ft.Padding.only(top=16, bottom=12),
                content=ft.Column(
                    controls=[
                        ft.Container(
                            width=44,
                            height=44,
                            border_radius=12,
                            gradient=ft.LinearGradient(
                                colors=[ACCENT_CYAN, ACCENT_BLUE],
                                begin=ft.Alignment.TOP_LEFT,
                                end=ft.Alignment.BOTTOM_RIGHT,
                            ),
                            alignment=ft.Alignment.CENTER,
                            content=ft.Icon(ft.Icons.CAST, color="#06101F", size=24),
                        ),
                        ft.Text("CastBridge", size=11, weight=ft.FontWeight.W_700, color=TEXT_PRIMARY),
                    ],
                    horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                    spacing=4,
                ),
            ),
            destinations=[
                ft.NavigationRailDestination(
                    icon=ft.Icons.SCREEN_SHARE,
                    selected_icon=ft.Icons.SCREEN_SHARE,
                    label="Host",
                ),
                ft.NavigationRailDestination(
                    icon=ft.Icons.TV,
                    selected_icon=ft.Icons.CAST_CONNECTED,
                    label="Viewer",
                ),
                ft.NavigationRailDestination(
                    icon=ft.Icons.SWAP_HORIZ,
                    selected_icon=ft.Icons.SWAP_HORIZ,
                    label="Drop",
                ),
                ft.NavigationRailDestination(
                    icon=ft.Icons.SECURITY,
                    selected_icon=ft.Icons.SHIELD,
                    label="Security",
                ),
            ],
            on_change=self._on_nav_change,
        )

        self.rail_divider = ft.VerticalDivider(width=1, color=BORDER_SUBTLE)

        self.nav_bar = ft.NavigationBar(
            selected_index=self._active_tab,
            bgcolor=BG_RAIL,
            indicator_color=ft.Colors.with_opacity(0.22, ACCENT_CYAN),
            label_behavior=ft.NavigationBarLabelBehavior.ALWAYS_SHOW,
            destinations=[
                ft.NavigationBarDestination(icon=ft.Icons.SCREEN_SHARE, label="Host"),
                ft.NavigationBarDestination(icon=ft.Icons.TV, selected_icon=ft.Icons.CAST_CONNECTED, label="Viewer"),
                ft.NavigationBarDestination(icon=ft.Icons.SWAP_HORIZ, label="Drop"),
                ft.NavigationBarDestination(icon=ft.Icons.SECURITY, selected_icon=ft.Icons.SHIELD, label="Security"),
            ],
            on_change=self._on_nav_change,
        )

        self.content_area = ft.Container(
            content=self._tabs[self._active_tab],
            expand=True,
            bgcolor=BG_ROOT,
        )

        self.root_row = ft.Row(
            controls=[self.nav_rail, self.rail_divider, self.content_area],
            expand=True,
            spacing=0,
            vertical_alignment=ft.CrossAxisAlignment.STRETCH,
        )

        self.root_shell = ft.Container(
            content=self.root_row,
            expand=True,
            bgcolor=BG_ROOT,
        )
        self.page.add(self.root_shell)

    def _sync_stage_heights(self) -> None:
        h = self._stage_height()
        self.host_preview_container.height = h
        self.host_preview_gesture.height = h
        self.host_preview_image.height = h
        self.viewer_stage_container.height = h
        self.viewer_gesture.height = h
        self.viewer_image.height = h

    def _update_layout_for_width(self, width: float) -> None:
        want_desktop = width >= DESKTOP_BREAKPOINT
        self._is_desktop_layout = want_desktop
        self._sync_stage_heights()
        if self._viewer_fullscreen and self._active_tab == 1:
            self.nav_rail.visible = False
            self.rail_divider.visible = False
            self.page.navigation_bar = None
            return

        if want_desktop:
            self.nav_rail.visible = True
            self.rail_divider.visible = True
            self.page.navigation_bar = None
        else:
            self.nav_rail.visible = False
            self.rail_divider.visible = False
            self.page.navigation_bar = self.nav_bar
        self._safe_update()

    def _on_page_resize(self, e: Any) -> None:
        self._update_layout_for_width(self._effective_width())

    def _on_nav_change(self, e: Any) -> None:
        idx = int(e.control.selected_index or 0)
        if idx == self._active_tab:
            return
        self._active_tab = idx
        self.nav_rail.selected_index = idx
        self.nav_bar.selected_index = idx
        self.content_area.content = self._tabs[idx]
        if idx == 3:
            self._refresh_security_view()
        elif idx == 2:
            self._refresh_bridge_view()
        self._safe_update()

    # ------------------------------------------------------------------
    # Backend callback wiring
    # ------------------------------------------------------------------

    def _wire_callbacks(self) -> None:
        self.host.on_preview_frame = self._on_host_preview_frame
        self.host.on_status_change = lambda: self._refresh_host_status()
        self.host.on_clipboard = lambda entry: self._on_incoming_clipboard(entry)
        self.host.on_file_received = lambda shared: (
            self._refresh_bridge_view(),
            self._toast(f"Received {shared.name} ({format_bytes(shared.size)})", ACCENT_GREEN),
        )
        self.host.on_error = lambda msg: self._toast(f"Host error: {msg}", ACCENT_RED)

        self.guard.add_change_listener(lambda: self._refresh_security_view())
        self.guard.add_approval_listener(self._on_approval_request)

        self.transfer.add_change_listener(lambda: self._refresh_bridge_view())
        self.transfer.add_progress_listener(self._on_transfer_progress)

        self.viewer.on_frame = self._on_viewer_frame
        self.viewer.on_status = self._on_viewer_status
        self.viewer.on_state = self._on_viewer_state
        self.viewer.on_telemetry = self._on_viewer_telemetry
        self.viewer.on_clipboard = lambda entry: self._on_incoming_clipboard(entry)
        self.viewer.on_files = lambda files: self._refresh_bridge_view()
        self.viewer.on_control_result = lambda ok, msg: self._toast(
            f"Remote: {msg}", ACCENT_GREEN if ok else ACCENT_AMBER
        )

    # ------------------------------------------------------------------
    # Periodic UI Heartbeat (1 Hz)
    # ------------------------------------------------------------------

    async def _ui_heartbeat_loop(self) -> None:
        while not self._closed:
            try:
                await asyncio.sleep(1.0)
                if self._closed:
                    break
                changed = False

                # Host recording timer
                if self.host.recorder.is_recording:
                    self.host_rec_label.value = (
                        f"REC {_format_duration(self.host.recorder.duration_s)} "
                        f"({format_bytes(self.host.recorder.bytes_written)})"
                    )
                    changed = True
                elif self.host_rec_label.value:
                    self.host_rec_label.value = ""
                    changed = True

                # Viewer recording timer
                if self.viewer.recorder.is_recording:
                    self.viewer_rec_label.value = (
                        f"REC {_format_duration(self.viewer.recorder.duration_s)} "
                        f"({format_bytes(self.viewer.recorder.bytes_written)})"
                    )
                    changed = True
                elif self.viewer_rec_label.value:
                    self.viewer_rec_label.value = ""
                    changed = True

                # Keep effective throttle readout fresh
                if self.host.is_running:
                    thr = " [AUTO-THROTTLED]" if self.host.is_throttled else ""
                    self.host_effective_text.value = (
                        f"Effective: {self.host.effective_resolution} • {self.host.effective_fps} FPS "
                        f"• Q{self.host.effective_quality}%{thr}"
                    )
                    self.host_effective_text.color = ACCENT_AMBER if self.host.is_throttled else TEXT_MUTED
                    changed = True

                # Keep connected device latencies fresh when viewing Security tab
                if self._active_tab == 3 and (self.host.is_running or self.guard.list_clients()):
                    self._refresh_security_view()
                    changed = False  # already updated inside

                if changed:
                    self._safe_update()
            except asyncio.CancelledError:
                break
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Host Tab Handlers
    # ------------------------------------------------------------------

    def _update_pairing_guide(self) -> None:
        ip = self.host.lan_ip
        port = self.host.port
        pin = self.guard.pin
        self.guide_option_a_text.value = (
            f"1. Connect TV/Phone to same Wi-Fi → 2. Open Chrome/TV Browser to "
            f"http://{ip}:{port} → 3. Enter PIN: {pin}"
        )
        self.guide_option_b_text.value = (
            f"Open CastBridge Pro on Android → Watch & Control → Enter {ip} & PIN {pin}"
        )

    def _refresh_host_qr_and_links(self) -> None:
        url = self.host.lan_url
        pin = self.guard.pin
        join_link = build_join_link(url, pin)
        self.copy_url_btn.action = ft.CopyToClipboard(url)
        self.copy_join_btn.action = ft.CopyToClipboard(join_link)
        self.host_qr_image.src = generate_qr_base64(join_link)
        self._update_pairing_guide()

    def _refresh_host_identity(self) -> None:
        ip = self.host.refresh_lan_ip()
        url = self.host.lan_url
        self.host_room_code_text.value = self.guard.formatted_room_code()
        self.host_pin_input.value = self.guard.pin
        self.host_url_text.value = url
        alts = [c for c in get_candidate_ips() if c != ip]
        self.host_alt_ips_text.value = (
            f"Other LAN IPs: {', '.join(f'http://{a}:{self.host.port}' for a in alts[:2])}"
            if alts
            else "Offline LAN ready • Share URL or scan QR on the same Wi-Fi"
        )
        self._refresh_host_qr_and_links()
        self._safe_update()

    def _rotate_room_code(self) -> None:
        self.guard.regenerate_room_code()
        self.host_room_code_text.value = self.guard.formatted_room_code()
        self._refresh_security_view()
        self._toast(f"New Room Code: {self.guard.formatted_room_code()}", ACCENT_CYAN)

    def _apply_custom_pin(self, e: Any = None) -> None:
        ok, msg = self.guard.set_pin(self.host_pin_input.value or "")
        if ok:
            self._toast(f"Security PIN updated to {msg}.", ACCENT_GREEN)
        else:
            self.host_pin_input.value = self.guard.pin
            self._toast(msg, ACCENT_RED)
        self._refresh_host_qr_and_links()
        self._refresh_security_view()

    def _randomize_pin(self, e: Any = None) -> None:
        new_pin = self.guard.regenerate_pin()
        self.host_pin_input.value = new_pin
        self._refresh_host_qr_and_links()
        self._refresh_security_view()
        self._toast(f"New Security PIN: {new_pin}", ACCENT_AMBER)

    def _refresh_monitor_dropdown(self, notify: bool = False) -> None:
        monitors = self.host.list_monitors()
        opts = [ft.DropdownOption(key=str(m["id"]), text=m["label"]) for m in monitors]
        if self.host.custom_region:
            r = self.host.custom_region
            opts.append(
                ft.DropdownOption(
                    key=str(MonitorCaptureSource.CUSTOM_REGION_ID),
                    text=f"Custom Region ({r['width']}×{r['height']} @ {r['left']},{r['top']})",
                )
            )
        self.monitor_dropdown.options = opts
        self.monitor_dropdown.value = str(self.host.monitor_id)
        if notify:
            self._toast(f"Detected {len(monitors)} display source(s).", ACCENT_CYAN)
        self._safe_update()

    def _on_monitor_selected(self, e: Any) -> None:
        val = e.control.value
        if val is None:
            return
        try:
            mid = int(val)
        except ValueError:
            return
        self.host.set_monitor(mid)
        self._toast("Capture source switched live.", ACCENT_CYAN)

    def _open_custom_region_dialog(self, e: Any = None) -> None:
        cur = self.host.custom_region or {"left": 0, "top": 0, "width": 1280, "height": 720}
        tf_x = ft.TextField(label="Left (X)", value=str(cur["left"]), width=110, keyboard_type=ft.KeyboardType.NUMBER)
        tf_y = ft.TextField(label="Top (Y)", value=str(cur["top"]), width=110, keyboard_type=ft.KeyboardType.NUMBER)
        tf_w = ft.TextField(label="Width", value=str(cur["width"]), width=110, keyboard_type=ft.KeyboardType.NUMBER)
        tf_h = ft.TextField(label="Height", value=str(cur["height"]), width=110, keyboard_type=ft.KeyboardType.NUMBER)

        def apply_region(ev: Any) -> None:
            try:
                region = {
                    "left": int(tf_x.value or 0),
                    "top": int(tf_y.value or 0),
                    "width": max(160, int(tf_w.value or 1280)),
                    "height": max(120, int(tf_h.value or 720)),
                }
            except ValueError:
                self._toast("Region values must be integers.", ACCENT_RED)
                return
            self.host.set_monitor(MonitorCaptureSource.CUSTOM_REGION_ID, custom_region=region)
            self._refresh_monitor_dropdown()
            self._close_modal(dlg)
            self._toast(f"Capturing region {region['width']}×{region['height']}.", ACCENT_GREEN)

        dlg = ft.AlertDialog(
            title=ft.Text("Custom Screen Region", color=TEXT_PRIMARY),
            bgcolor=BG_CARD,
            content=ft.Column(
                tight=True,
                spacing=10,
                controls=[
                    ft.Text("Enter desktop coordinates (pixels) to stream a specific window area.", size=12, color=TEXT_MUTED),
                    ft.Row(controls=[tf_x, tf_y], spacing=10),
                    ft.Row(controls=[tf_w, tf_h], spacing=10),
                ],
            ),
            actions=[
                ft.TextButton("Cancel", on_click=lambda ev: self._close_modal(dlg)),
                ft.FilledButton(content="Apply Region", bgcolor=ACCENT_CYAN, color="#06101F", on_click=apply_region),
            ],
        )
        self._show_modal(dlg)

    def _on_res_selected(self, e: Any) -> None:
        if e.control.value:
            self.host.set_resolution(str(e.control.value))
            self.host_effective_text.value = (
                f"Target: {self.host.resolution_preset} • {self.host.target_fps} FPS • Q{self.host.target_quality}%"
            )
            self._safe_update()

    def _on_fps_selected(self, e: Any) -> None:
        if e.control.value:
            self.host.set_fps(int(e.control.value))
            self.host_effective_text.value = (
                f"Target: {self.host.resolution_preset} • {self.host.target_fps} FPS • Q{self.host.target_quality}%"
            )
            self._safe_update()

    def _on_quality_changed(self, e: Any) -> None:
        q = int(round(e.control.value or 72))
        self.host.set_quality(q)
        self.quality_label.value = f"JPEG Quality: {q}%"
        self.host_effective_text.value = (
            f"Target: {self.host.resolution_preset} • {self.host.target_fps} FPS • Q{q}%"
        )
        self._safe_update()

    def _on_throttle_toggled(self, e: Any) -> None:
        self.host.set_auto_throttle(bool(e.control.value))
        self._toast(
            "Auto-Bandwidth Throttle enabled." if e.control.value else "Auto-Bandwidth Throttle disabled.",
            ACCENT_CYAN,
        )

    def _on_remote_ctrl_toggled(self, e: Any) -> None:
        val = bool(e.control.value)
        self.host.set_allow_remote_control(val)
        self.remote_ctrl_switch_host.value = val
        self.sec_remote_switch.value = val
        self._refresh_security_view()
        self._toast(
            "Remote Slide/Media Control ENABLED." if val else "Remote Slide/Media Control LOCKED.",
            ACCENT_GREEN if val else TEXT_MUTED,
        )

    def _toggle_blackout(self, e: Any = None) -> None:
        new_state = not self.guard.blackout
        self.host.set_blackout(new_state)
        self._sync_blackout_ui()
        self._toast(
            "Privacy Blackout ON — viewers see paused banner." if new_state else "Screen sharing resumed.",
            ACCENT_AMBER if new_state else ACCENT_GREEN,
        )

    def _on_blackout_switch(self, e: Any) -> None:
        self.host.set_blackout(bool(e.control.value))
        self._sync_blackout_ui()

    def _sync_blackout_ui(self) -> None:
        b = self.guard.blackout
        self.sec_blackout_switch.value = b
        self.blackout_btn.content = "Resume Screen" if b else "Privacy Blackout"
        self.blackout_btn.icon = ft.Icons.VISIBILITY if b else ft.Icons.VISIBILITY_OFF
        self._refresh_host_status()

    def _toggle_host_recording(self, e: Any = None) -> None:
        if self.host.recorder.is_recording:
            path = self.host.stop_recording()
            self.host_record_btn.content = "Record (.avi)"
            self.host_record_btn.icon = ft.Icons.FIBER_MANUAL_RECORD
            self.host_rec_label.value = ""
            if path:
                self._toast(f"Recording saved: {path.name}", ACCENT_GREEN)
            else:
                self._toast("Recording stopped (no frames captured).", ACCENT_AMBER)
        else:
            if not self.host.is_running:
                self._toast("Start Hosting before recording the host stream.", ACCENT_AMBER)
                return
            path = self.host.start_recording()
            self.host_record_btn.content = "Stop Recording"
            self.host_record_btn.icon = ft.Icons.STOP_CIRCLE
            self._toast(f"Recording to {path.name}", ACCENT_RED)
        self._safe_update()

    async def _toggle_host_server(self) -> None:
        if self.host.is_running:
            await self.host.stop()
            self.host_record_btn.content = "Record (.avi)"
            self.host_record_btn.icon = ft.Icons.FIBER_MANUAL_RECORD
            self._refresh_host_status()
            self._toast("Hosting stopped.", TEXT_MUTED)
        else:
            try:
                await self.host.start()
                self._refresh_host_identity()
                self._refresh_monitor_dropdown()
                self._refresh_host_status()
                self._toast(f"Live at {self.host.lan_url}", ACCENT_GREEN)
            except Exception as exc:
                self._toast(str(exc), ACCENT_RED)

    def _refresh_host_status(self) -> None:
        if self.host.is_running:
            self.start_host_btn.content = "Stop Hosting"
            self.start_host_btn.icon = ft.Icons.STOP_SCREEN_SHARE
            self.start_host_btn.bgcolor = ACCENT_RED
            self.start_host_btn.color = TEXT_PRIMARY
            if self.guard.blackout:
                pill_text, pill_color = "PAUSED", ACCENT_AMBER
            else:
                pill_text, pill_color = "LIVE", ACCENT_GREEN
        else:
            self._host_has_frame = False
            self.host_preview_container.content = self.host_preview_placeholder
            self.start_host_btn.content = "Start Hosting"
            self.start_host_btn.icon = ft.Icons.SCREEN_SHARE
            self.start_host_btn.bgcolor = ACCENT_CYAN
            self.start_host_btn.color = "#06101F"
            pill_text, pill_color = "OFFLINE", TEXT_MUTED

        self.host_status_pill.content = ft.Text(pill_text, size=11, weight=ft.FontWeight.BOLD, color=pill_color)
        self.host_status_pill.bgcolor = ft.Colors.with_opacity(0.14, pill_color)
        self.host_status_pill.border = ft.Border.all(1, ft.Colors.with_opacity(0.4, pill_color))
        self._safe_update()

    def _on_host_preview_frame(self, jpeg_bytes: bytes, tele: dict[str, Any]) -> None:
        if self._closed or self._active_tab != 0 or not jpeg_bytes:
            return
        self._host_img_size = (int(tele.get("width") or 1280), int(tele.get("height") or 720))
        # Flet 1.2.2 replaced Image.src_base64 with Image.src (accepts base64 string or bytes).
        self.host_preview_image.src = _jpeg_to_base64(jpeg_bytes)
        if not self._host_has_frame:
            self._host_has_frame = True
            self.host_preview_container.content = self.host_preview_image
            self._safe_control_update(self.host_preview_container)
        else:
            self._safe_control_update(self.host_preview_image)
        vcount = int(tele.get("viewers") or 0)
        self.host_tele_viewers.value = f"{vcount} Viewer{'s' if vcount != 1 else ''}"
        self.host_tele_fps.value = f"{float(tele.get('fps') or 0):.1f} FPS"
        self.host_tele_bw.value = f"{float(tele.get('bandwidth_kbps') or 0):.0f} KB/s"
        mode_txt = "WHITEBOARD MODE" if tele.get("using_fallback") else "DESKTOP MSS"
        mode_col = ACCENT_AMBER if tele.get("using_fallback") else ACCENT_CYAN
        self.host_mode_pill.content = ft.Text(mode_txt, size=11, weight=ft.FontWeight.BOLD, color=mode_col)
        self._safe_control_update(self.host_tele_viewers)
        self._safe_control_update(self.host_tele_fps)
        self._safe_control_update(self.host_tele_bw)

    # Host interactive whiteboard/preview annotation handlers
    def _set_host_ann_mode(self, mode: str) -> None:
        self._host_ann_mode = mode
        self._style_chip(self.host_ann_off_btn, mode == "off", TEXT_PRIMARY)
        self._style_chip(self.host_ann_laser_btn, mode == "laser", ACCENT_RED)
        self._style_chip(self.host_ann_draw_btn, mode == "draw", ACCENT_CYAN)
        self._safe_update()

    def _set_host_ann_color(self, color: str) -> None:
        self._host_ann_color = color
        self._style_chip(self.host_col_red_btn, color == "red", ACCENT_RED)
        self._style_chip(self.host_col_cyan_btn, color == "cyan", ACCENT_CYAN)
        self._safe_update()

    def _on_host_stage_resize(self, e: ft.LayoutSizeChangeEvent) -> None:
        self._host_box_size = (float(e.width or 640), float(e.height or 360))

    def _host_norm_pos(self, pos: Any) -> tuple[float, float]:
        return _map_contain_coords(
            float(pos.x),
            float(pos.y),
            self._host_box_size[0],
            self._host_box_size[1],
            self._host_img_size[0],
            self._host_img_size[1],
        )

    def _on_host_tap_down(self, e: ft.TapEvent) -> None:
        if self._host_ann_mode == "off":
            return
        nx, ny = self._host_norm_pos(e.local_position)
        if self._host_ann_mode == "laser":
            self.host.annotations.update_laser("host_local", nx, ny, color=self._host_ann_color, active=True)
        elif self._host_ann_mode == "draw":
            sid = secrets.token_hex(4)
            self.host.annotations.start_stroke("host_local", sid, nx, ny, color=self._host_ann_color, size=6)
            self.host.annotations.end_stroke("host_local", sid)

    def _on_host_pan_start(self, e: ft.DragStartEvent) -> None:
        if self._host_ann_mode == "off":
            return
        nx, ny = self._host_norm_pos(e.local_position)
        if self._host_ann_mode == "laser":
            self.host.annotations.update_laser("host_local", nx, ny, color=self._host_ann_color, active=True)
        elif self._host_ann_mode == "draw":
            self._host_stroke_id = secrets.token_hex(4)
            self.host.annotations.start_stroke(
                "host_local", self._host_stroke_id, nx, ny, color=self._host_ann_color, size=6
            )

    def _on_host_pan_update(self, e: ft.DragUpdateEvent) -> None:
        if self._host_ann_mode == "off":
            return
        nx, ny = self._host_norm_pos(e.local_position)
        if self._host_ann_mode == "laser":
            self.host.annotations.update_laser("host_local", nx, ny, color=self._host_ann_color, active=True)
        elif self._host_ann_mode == "draw" and self._host_stroke_id:
            self.host.annotations.add_stroke_point("host_local", self._host_stroke_id, nx, ny)

    def _on_host_pan_end(self, e: ft.DragEndEvent) -> None:
        if self._host_ann_mode == "laser":
            self.host.annotations.update_laser("host_local", 0, 0, color=self._host_ann_color, active=False)
        elif self._host_ann_mode == "draw" and self._host_stroke_id:
            self.host.annotations.end_stroke("host_local", self._host_stroke_id)
            self._host_stroke_id = ""

    # ------------------------------------------------------------------
    # Viewer Tab Handlers & Scan QR / Quick Join
    # ------------------------------------------------------------------

    async def _apply_join_payload(self, raw_text: str, source_label: str = "Join Link") -> bool:
        url, pin = parse_join_payload(raw_text)
        if not url:
            self._toast(f"No valid CastBridge link or URL found in {source_label}.", ACCENT_RED)
            return False

        self.viewer_host_input.value = url
        if pin:
            self.viewer_pin_input.value = pin
        self._safe_update()

        if pin:
            self._toast(f"Joined via {source_label}: {url} (PIN filled)", ACCENT_GREEN)
            if self.viewer.status in ("connecting", "pending", "connected", "reconnecting"):
                await self.viewer.disconnect()
            await self._toggle_viewer_connection()
            return True

        self._toast(f"Host URL filled from {source_label} — enter the 4-digit PIN to connect.", ACCENT_AMBER)
        return True

    async def _pick_and_decode_qr(self, dlg_ref: Optional[ft.AlertDialog] = None) -> None:
        try:
            picked = await self.file_picker.pick_files(
                dialog_title="Select or capture a CastBridge Pro QR code image",
                file_type=ft.FilePickerFileType.IMAGE,
                allow_multiple=False,
            )
        except Exception as exc:
            self._toast(f"Image picker unavailable: {exc}", ACCENT_RED)
            return
        if not picked:
            return
        f = picked[0]
        if not f.path:
            self._toast("Use the clipboard join link option in browser mode.", ACCENT_AMBER)
            return

        try:
            decoded = await asyncio.to_thread(decode_qr_image, f.path)
        except Exception as exc:
            self._toast(f"Could not read QR image: {exc}", ACCENT_RED)
            return

        if not decoded:
            self._toast(
                "No readable QR code found. Try a clearer photo or paste the Copy Join Link URL.",
                ACCENT_AMBER,
            )
            return

        if dlg_ref is not None:
            self._close_modal(dlg_ref)
        await self._apply_join_payload(decoded, source_label="QR Code")

    async def _quick_join_from_clipboard(self, dlg_ref: Optional[ft.AlertDialog] = None) -> None:
        try:
            clip_text = await self.clipboard.get()
        except Exception as exc:
            self._toast(f"Clipboard unavailable: {exc}", ACCENT_AMBER)
            return
        if not clip_text or not clip_text.strip():
            self._toast("Clipboard is empty — copy a Join Link or URL first.", ACCENT_AMBER)
            return
        if dlg_ref is not None:
            self._close_modal(dlg_ref)
        await self._apply_join_payload(clip_text, source_label="Clipboard")

    def _open_quick_join_dialog(self, e: Any = None) -> None:
        paste_tf = ft.TextField(
            label="Paste Join Link or Host URL",
            hint_text="castbridge://join?url=http://192.168.x.x:8765&pin=1234",
            bgcolor=BG_ROOT,
            border_color=BORDER_SUBTLE,
            focused_border_color=ACCENT_CYAN,
            color=TEXT_PRIMARY,
            dense=True,
        )

        async def apply_pasted() -> None:
            raw = (paste_tf.value or "").strip()
            if not raw:
                self._toast("Paste a join link or URL first.", ACCENT_AMBER)
                return
            self._close_modal(dlg)
            await self._apply_join_payload(raw, source_label="Join Link")

        dlg = ft.AlertDialog(
            title=ft.Row(
                controls=[
                    ft.Icon(ft.Icons.QR_CODE_2, color=ACCENT_GREEN),
                    ft.Text("Scan QR / Quick Join", color=TEXT_PRIMARY),
                ],
                spacing=8,
            ),
            bgcolor=BG_CARD,
            content=ft.Column(
                tight=True,
                spacing=12,
                controls=[
                    ft.Text(
                        "Snap/pick the Host QR code image (pure-Python decoder, no extra native libs) "
                        "or paste a copied Join Link for instant auto-PIN pairing.",
                        size=12,
                        color=TEXT_MUTED,
                    ),
                    ft.Row(
                        controls=[
                            ft.FilledButton(
                                content="Scan / Pick QR Image",
                                icon=ft.Icons.CAMERA_ALT,
                                bgcolor=ACCENT_GREEN,
                                color="#06101F",
                                on_click=lambda ev: self.page.run_task(self._pick_and_decode_qr, dlg),
                            ),
                            ft.OutlinedButton(
                                content="Paste from Clipboard",
                                icon=ft.Icons.CONTENT_PASTE,
                                style=ft.ButtonStyle(color=ACCENT_CYAN, side=ft.BorderSide(1, ACCENT_CYAN)),
                                on_click=lambda ev: self.page.run_task(self._quick_join_from_clipboard, dlg),
                            ),
                        ],
                        wrap=True,
                        spacing=8,
                    ),
                    ft.Divider(height=1, color=BORDER_SUBTLE),
                    paste_tf,
                ],
            ),
            actions=[
                ft.TextButton("Cancel", on_click=lambda ev: self._close_modal(dlg)),
                ft.FilledButton(
                    content="Apply & Connect",
                    bgcolor=ACCENT_CYAN,
                    color="#06101F",
                    on_click=lambda ev: self.page.run_task(apply_pasted),
                ),
            ],
        )
        self._show_modal(dlg)

    async def _toggle_viewer_connection(self) -> None:
        if self.viewer.status in ("connecting", "pending", "connected", "reconnecting"):
            await self.viewer.disconnect()
            self.viewer_connect_btn.content = "Connect"
            self.viewer_connect_btn.icon = ft.Icons.CAST_CONNECTED
            self.viewer_connect_btn.bgcolor = ACCENT_CYAN
            self.viewer_connect_btn.color = "#06101F"
            self._update_remote_buttons(False)
            self._safe_update()
            return

        host_val = (self.viewer_host_input.value or "").strip()
        pin_val = (self.viewer_pin_input.value or "").strip()
        name_val = (self.viewer_name_input.value or self._device_label).strip()
        try:
            await self.viewer.start(
                host=host_val,
                pin=pin_val,
                device_name=name_val,
                device_type_hint=self._device_type_hint,
            )
            self.viewer_connect_btn.content = "Disconnect"
            self.viewer_connect_btn.icon = ft.Icons.POWER_SETTINGS_NEW
            self.viewer_connect_btn.bgcolor = ACCENT_RED
            self.viewer_connect_btn.color = TEXT_PRIMARY
            self._safe_update()
        except Exception as exc:
            self._toast(str(exc), ACCENT_RED)

    def _on_viewer_status(self, status: str, detail: str) -> None:
        color_map = {
            "disconnected": TEXT_MUTED,
            "connecting": ACCENT_CYAN,
            "pending": ACCENT_AMBER,
            "connected": ACCENT_GREEN,
            "reconnecting": ACCENT_AMBER,
            "error": ACCENT_RED,
        }
        col = color_map.get(status, TEXT_MUTED)
        self.viewer_status_pill.content = ft.Text(status.upper(), size=11, weight=ft.FontWeight.BOLD, color=col)
        self.viewer_status_pill.bgcolor = ft.Colors.with_opacity(0.14, col)
        self.viewer_status_pill.border = ft.Border.all(1, ft.Colors.with_opacity(0.4, col))
        self.viewer_status_msg.value = detail or status.title()

        if status in ("disconnected", "error"):
            self._viewer_has_frame = False
            self.viewer_stage_container.content = self.viewer_placeholder
            self.viewer_connect_btn.content = "Connect"
            self.viewer_connect_btn.icon = ft.Icons.CAST_CONNECTED
            self.viewer_connect_btn.bgcolor = ACCENT_CYAN
            self.viewer_connect_btn.color = "#06101F"
            self._update_remote_buttons(False)
            if status == "error" and detail:
                self._toast(detail, ACCENT_RED)
        elif status == "connected":
            self._update_remote_buttons(self.viewer.allow_remote_control)
            self._toast("Connected to Host stream!", ACCENT_GREEN)
        self._safe_update()

    def _on_viewer_state(self, state: dict[str, Any]) -> None:
        allow_ctrl = bool(state.get("allow_remote_control", False))
        blackout = bool(state.get("blackout", False))
        self._update_remote_buttons(allow_ctrl and self.viewer.status == "connected")
        if blackout:
            self.viewer_status_pill.content = ft.Text("HOST PAUSED", size=11, weight=ft.FontWeight.BOLD, color=ACCENT_AMBER)
            self.viewer_status_pill.bgcolor = ft.Colors.with_opacity(0.14, ACCENT_AMBER)
            self.viewer_status_pill.border = ft.Border.all(1, ft.Colors.with_opacity(0.4, ACCENT_AMBER))
        elif self.viewer.status == "connected":
            self.viewer_status_pill.content = ft.Text("LIVE", size=11, weight=ft.FontWeight.BOLD, color=ACCENT_GREEN)
            self.viewer_status_pill.bgcolor = ft.Colors.with_opacity(0.14, ACCENT_GREEN)
            self.viewer_status_pill.border = ft.Border.all(1, ft.Colors.with_opacity(0.4, ACCENT_GREEN))
        self._safe_update()

    def _update_remote_buttons(self, enabled: bool) -> None:
        for btn in self.remote_btns:
            btn.disabled = not enabled
        col = ACCENT_GREEN if enabled else TEXT_MUTED
        txt = "ENABLED BY HOST" if enabled else "LOCKED BY HOST"
        self.remote_perm_pill.content = ft.Text(txt, size=11, weight=ft.FontWeight.BOLD, color=col)
        self.remote_perm_pill.bgcolor = ft.Colors.with_opacity(0.14, col)
        self.remote_perm_pill.border = ft.Border.all(1, ft.Colors.with_opacity(0.4, col))

    def _on_viewer_frame(self, jpeg_bytes: bytes, w: int, h: int) -> None:
        if self._closed or self._active_tab != 1 or not jpeg_bytes:
            return
        if w > 0 and h > 0:
            self._viewer_img_size = (w, h)
        # Flet 1.2.2 replaced Image.src_base64 with Image.src (accepts base64 string or bytes).
        self.viewer_image.src = _jpeg_to_base64(jpeg_bytes)
        if not self._viewer_has_frame:
            self._viewer_has_frame = True
            self.viewer_stage_container.content = self.viewer_image
            self._safe_control_update(self.viewer_stage_container)
        else:
            self._safe_control_update(self.viewer_image)

    def _on_viewer_telemetry(self, tele: dict[str, Any]) -> None:
        if self._closed:
            return
        self.viewer_tele_fps.value = f"{float(tele.get('fps') or 0):.1f} FPS"
        lat = float(tele.get("latency_ms") or 0)
        self.viewer_tele_lat.value = f"{lat:.0f} ms" if lat > 0 else "-- ms"
        self.viewer_tele_lat.color = ACCENT_RED if lat > 150 else (ACCENT_AMBER if lat > 80 else ACCENT_GREEN)
        self.viewer_tele_br.value = f"{float(tele.get('bitrate_kbps') or 0):.0f} KB/s"
        w, h = int(tele.get("width") or 0), int(tele.get("height") or 0)
        self.viewer_tele_res.value = f"{w}×{h}" if (w > 0 and h > 0) else "--"
        if self._active_tab == 1:
            self._safe_control_update(self.viewer_tele_fps)
            self._safe_control_update(self.viewer_tele_lat)
            self._safe_control_update(self.viewer_tele_br)
            self._safe_control_update(self.viewer_tele_res)

    def _set_viewer_ann_mode(self, mode: str) -> None:
        self._viewer_ann_mode = mode
        self._style_chip(self.viewer_ann_off_btn, mode == "off", TEXT_PRIMARY)
        self._style_chip(self.viewer_ann_laser_btn, mode == "laser", ACCENT_RED)
        self._style_chip(self.viewer_ann_draw_btn, mode == "draw", ACCENT_CYAN)
        self._safe_update()

    def _set_viewer_ann_color(self, color: str) -> None:
        self._viewer_ann_color = color
        self._style_chip(self.viewer_col_red_btn, color == "red", ACCENT_RED)
        self._style_chip(self.viewer_col_cyan_btn, color == "cyan", ACCENT_CYAN)
        self._safe_update()

    def _on_viewer_stage_resize(self, e: ft.LayoutSizeChangeEvent) -> None:
        self._viewer_box_size = (float(e.width or 640), float(e.height or 360))

    def _viewer_norm_pos(self, pos: Any) -> tuple[float, float]:
        return _map_contain_coords(
            float(pos.x),
            float(pos.y),
            self._viewer_box_size[0],
            self._viewer_box_size[1],
            self._viewer_img_size[0],
            self._viewer_img_size[1],
        )

    def _on_viewer_tap_down(self, e: ft.TapEvent) -> None:
        if self._viewer_ann_mode == "off":
            return
        nx, ny = self._viewer_norm_pos(e.local_position)
        if self._viewer_ann_mode == "laser":
            self.page.run_task(self.viewer.send_laser, nx, ny, self._viewer_ann_color, True)
        elif self._viewer_ann_mode == "draw":
            sid = secrets.token_hex(4)
            self.page.run_task(self._single_dot_stroke, sid, nx, ny)

    async def _single_dot_stroke(self, sid: str, nx: float, ny: float) -> None:
        await self.viewer.send_draw_start(sid, nx, ny, self._viewer_ann_color, 5)
        await self.viewer.send_draw_end(sid)

    def _on_viewer_pan_start(self, e: ft.DragStartEvent) -> None:
        if self._viewer_ann_mode == "off":
            return
        nx, ny = self._viewer_norm_pos(e.local_position)
        if self._viewer_ann_mode == "laser":
            self.page.run_task(self.viewer.send_laser, nx, ny, self._viewer_ann_color, True)
        elif self._viewer_ann_mode == "draw":
            self._viewer_stroke_id = secrets.token_hex(4)
            self.page.run_task(
                self.viewer.send_draw_start, self._viewer_stroke_id, nx, ny, self._viewer_ann_color, 5
            )

    def _on_viewer_pan_update(self, e: ft.DragUpdateEvent) -> None:
        if self._viewer_ann_mode == "off":
            return
        nx, ny = self._viewer_norm_pos(e.local_position)
        if self._viewer_ann_mode == "laser":
            self.page.run_task(self.viewer.send_laser, nx, ny, self._viewer_ann_color, True)
        elif self._viewer_ann_mode == "draw" and self._viewer_stroke_id:
            self.page.run_task(self.viewer.send_draw_point, self._viewer_stroke_id, nx, ny)

    def _on_viewer_pan_end(self, e: ft.DragEndEvent) -> None:
        if self._viewer_ann_mode == "laser":
            self.page.run_task(self.viewer.send_laser, 0.0, 0.0, self._viewer_ann_color, False)
        elif self._viewer_ann_mode == "draw" and self._viewer_stroke_id:
            sid = self._viewer_stroke_id
            self._viewer_stroke_id = ""
            self.page.run_task(self.viewer.send_draw_end, sid)

    async def _send_remote_action(self, action: str) -> None:
        ok = await self.viewer.send_remote_control(action)
        if not ok:
            self._toast("Connect to a Host first.", ACCENT_AMBER)

    def _toggle_viewer_fullscreen(self, e: Any = None) -> None:
        self._viewer_fullscreen = not self._viewer_fullscreen
        fs = self._viewer_fullscreen
        if self.viewer_connect_card is not None:
            self.viewer_connect_card.visible = not fs
        if self.viewer_header_row is not None:
            self.viewer_header_row.visible = not fs
        self.tab_viewer.padding = 4 if fs else 16
        self.viewer_fs_btn.content = "Exit Full Screen" if fs else "Full Screen"
        self.viewer_fs_btn.icon = ft.Icons.FULLSCREEN_EXIT if fs else ft.Icons.FULLSCREEN

        if self._is_desktop_os():
            try:
                self.page.window.full_screen = fs
            except Exception:
                pass
        self._update_layout_for_width(self._effective_width())
        self._safe_update()

    def _save_viewer_screenshot(self, e: Any = None) -> None:
        path = self.viewer.save_screenshot()
        if path:
            self._toast(f"Screenshot saved: {path}", ACCENT_GREEN)
        else:
            self._toast("No video frame received yet.", ACCENT_AMBER)

    def _toggle_viewer_recording(self, e: Any = None) -> None:
        if self.viewer.recorder.is_recording:
            path = self.viewer.stop_recording()
            self.viewer_record_btn.content = "Record (.avi)"
            self.viewer_record_btn.icon = ft.Icons.FIBER_MANUAL_RECORD
            self.viewer_rec_label.value = ""
            if path:
                self._toast(f"Saved recording: {path.name}", ACCENT_GREEN)
            else:
                self._toast("Recording stopped (no frames captured).", ACCENT_AMBER)
        else:
            if not self.viewer.is_connected:
                self._toast("Connect to a stream before recording.", ACCENT_AMBER)
                return
            path = self.viewer.start_recording()
            self.viewer_record_btn.content = "Stop Recording"
            self.viewer_record_btn.icon = ft.Icons.STOP_CIRCLE
            self._toast(f"Recording to {path.name}", ACCENT_RED)
        self._safe_update()

    # ------------------------------------------------------------------
    # Tab 3: Clipboard Sync & 4 MB Chunked File Drop
    # ------------------------------------------------------------------

    async def _pull_local_clipboard(self) -> None:
        try:
            text = await self.clipboard.get()
            if text:
                self.clip_input.value = text
                self._toast("Pulled text from local clipboard.", ACCENT_CYAN)
                self._safe_update()
            else:
                self._toast("Local clipboard is empty.", ACCENT_AMBER)
        except Exception as exc:
            self._toast(f"Clipboard unavailable: {exc}", ACCENT_AMBER)

    async def _push_clipboard_text(self) -> None:
        text = self.clip_input.value or ""
        if not text.strip():
            self._toast("Enter or pull some text first.", ACCENT_AMBER)
            return
        pushed_any = False
        if self.host.is_running:
            await self.host.push_clipboard(text, sender_name=self._device_label)
            pushed_any = True
        if self.viewer.is_connected:
            await self.viewer.send_clipboard(text)
            pushed_any = True
        if not pushed_any:
            self.transfer.record_clipboard(text, sender_id="local", sender_name=self._device_label, direction="local")
            self._toast("Saved locally. Start Hosting or Connect to sync to peers.", ACCENT_AMBER)
        else:
            self._toast("Clipboard synced to connected peer(s)!", ACCENT_GREEN)
        self._refresh_bridge_view()

    def _on_incoming_clipboard(self, entry: ClipboardEntry) -> None:
        self._refresh_bridge_view()
        self._toast(f"Clipboard received from {entry.sender_name}.", ACCENT_CYAN)

    async def _pick_and_send_file(self) -> None:
        try:
            picked = await self.file_picker.pick_files(
                dialog_title="Select file or APK to drop via local Wi-Fi",
                allow_multiple=False,
            )
        except Exception as exc:
            self._toast(f"File picker error: {exc}", ACCENT_RED)
            return
        if not picked:
            return
        f = picked[0]
        if not f.path:
            self._toast("Browser mode cannot read local paths directly — use Web Viewer Bridge Drop.", ACCENT_AMBER)
            return

        if self.viewer.is_connected and not self.host.is_running:
            try:
                self._toast(f"Uploading {f.name} (4 MB chunks)...", ACCENT_CYAN)
                await self.viewer.upload_file(f.path)
                self._toast(f"Uploaded {f.name} to Host!", ACCENT_GREEN)
            except Exception as exc:
                self._toast(f"Upload failed: {exc}", ACCENT_RED)
        elif self.host.is_running:
            try:
                shared = await self.host.share_file(f.path, sender_name=self._device_label)
                self._toast(f"Shared {shared.name} ({format_bytes(shared.size)}) with viewers!", ACCENT_GREEN)
            except Exception as exc:
                self._toast(f"Share failed: {exc}", ACCENT_RED)
        else:
            # Register locally so it's queued once hosting starts
            try:
                shared = self.transfer.register_shared_file(f.path, sender_name=self._device_label, direction="shared")
                self._toast(f"Queued {shared.name}. Start Hosting or Connect to send.", ACCENT_AMBER)
            except Exception as exc:
                self._toast(str(exc), ACCENT_RED)
        self._refresh_bridge_view()

    async def _download_offered_file(self, file_id: str, file_name: str) -> None:
        try:
            self._toast(f"Downloading {file_name} (4 MB chunks)...", ACCENT_CYAN)
            saved = await self.viewer.download_file(file_id, file_name)
            self._toast(f"Saved: {saved.name}", ACCENT_GREEN)
        except Exception as exc:
            self._toast(f"Download failed: {exc}", ACCENT_RED)
        self._refresh_bridge_view()

    async def _refresh_files_action(self) -> None:
        if self.viewer.is_connected:
            await self.viewer.refresh_files()
        self._refresh_bridge_view()

    def _open_transfers_folder(self, e: Any = None) -> None:
        if not _open_folder_best_effort(self.transfer.storage_dir):
            self._toast(f"Transfers folder: {self.transfer.storage_dir}", TEXT_MUTED)

    def _on_transfer_progress(self, prog: TransferProgress) -> None:
        if self._closed:
            return
        pct = prog.fraction * 100.0
        speed = format_bytes(prog.speed_bps) + "/s" if prog.speed_bps > 0 else "--"
        if prog.status == "active":
            self.transfer_progress_bar.visible = True
            self.transfer_progress_bar.value = prog.fraction
            self.transfer_status_text.value = (
                f"{prog.direction.title()}ing {prog.file_name}: {pct:.0f}%  "
                f"({format_bytes(prog.transferred_bytes)} / {format_bytes(prog.total_bytes)}) • {speed}"
            )
            self.transfer_status_text.color = ACCENT_CYAN
        elif prog.status == "done":
            self.transfer_progress_bar.visible = True
            self.transfer_progress_bar.value = 1.0
            self.transfer_status_text.value = (
                f"Completed {prog.file_name} ({format_bytes(prog.total_bytes)}) at {speed}"
            )
            self.transfer_status_text.color = ACCENT_GREEN
        elif prog.status == "error":
            self.transfer_progress_bar.visible = False
            self.transfer_status_text.value = f"Transfer failed ({prog.file_name}): {prog.error}"
            self.transfer_status_text.color = ACCENT_RED
        self._safe_control_update(self.transfer_progress_bar)
        self._safe_control_update(self.transfer_status_text)

    def _refresh_bridge_view(self) -> None:
        # Clipboard history list
        entries = self.transfer.list_clipboard()
        self.clip_history_col.controls.clear()
        if not entries:
            self.clip_history_col.controls.append(
                ft.Text("No clipboard entries synced yet.", size=12, color=TEXT_DIM)
            )
        else:
            for item in entries[:12]:
                preview = item.text if len(item.text) <= 140 else item.text[:140] + "…"
                ts = time.strftime("%H:%M:%S", time.localtime(item.timestamp))
                d_col = ACCENT_GREEN if item.direction == "received" else (ACCENT_CYAN if item.direction == "sent" else TEXT_MUTED)
                self.clip_history_col.controls.append(
                    ft.Container(
                        bgcolor=BG_ROOT,
                        border=ft.Border.all(1, BORDER_SUBTLE),
                        border_radius=10,
                        padding=10,
                        content=ft.Row(
                            controls=[
                                ft.Column(
                                    controls=[
                                        ft.Row(
                                            controls=[
                                                _pill(item.direction.upper(), d_col),
                                                ft.Text(f"{item.sender_name} • {ts}", size=11, color=TEXT_DIM),
                                            ],
                                            spacing=8,
                                        ),
                                        ft.Text(preview, size=12, color=TEXT_PRIMARY, selectable=True),
                                    ],
                                    spacing=4,
                                    expand=True,
                                ),
                                ft.IconButton(
                                    icon=ft.Icons.CONTENT_COPY,
                                    icon_color=ACCENT_CYAN,
                                    tooltip="Copy to my clipboard",
                                    action=ft.CopyToClipboard(item.text),
                                    on_click=lambda e: self._toast("Copied to clipboard!", ACCENT_GREEN),
                                ),
                            ],
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        ),
                    )
                )

        # Shared & received files list
        files = self.transfer.list_files()
        self.files_list_col.controls.clear()
        if not files:
            self.files_list_col.controls.append(
                ft.Text("Drop any .apk, video, PDF, or zip — transfers stream at full Wi-Fi speed.", size=12, color=TEXT_DIM)
            )
        else:
            for sf in files:
                ico, badge, bcol = _file_icon_and_badge(sf.name)
                actions: list[ft.Control] = []
                if sf.direction == "offered" and self.viewer.is_connected:
                    actions.append(
                        ft.FilledButton(
                            content="Download",
                            icon=ft.Icons.DOWNLOAD,
                            bgcolor=ACCENT_CYAN,
                            color="#06101F",
                            on_click=lambda e, fid=sf.file_id, fn=sf.name: self.page.run_task(
                                self._download_offered_file, fid, fn
                            ),
                        )
                    )
                if sf.path is not None:
                    actions.append(_pill("ON DISK", ACCENT_GREEN))
                self.files_list_col.controls.append(
                    ft.Container(
                        bgcolor=BG_ROOT,
                        border=ft.Border.all(1, BORDER_SUBTLE),
                        border_radius=12,
                        padding=10,
                        content=ft.Row(
                            controls=[
                                ft.Icon(ico, color=bcol, size=22),
                                ft.Column(
                                    controls=[
                                        ft.Row(
                                            controls=[
                                                ft.Text(sf.name, size=13, weight=ft.FontWeight.W_600, color=TEXT_PRIMARY),
                                                _pill(badge, bcol),
                                            ],
                                            spacing=6,
                                            wrap=True,
                                        ),
                                        ft.Text(
                                            f"{format_bytes(sf.size)} • from {sf.sender_name}"
                                            + (f" • sha256:{sf.sha256_short}" if sf.sha256_short else ""),
                                            size=11,
                                            color=TEXT_DIM,
                                        ),
                                    ],
                                    spacing=2,
                                    expand=True,
                                ),
                                ft.Row(controls=actions, spacing=6),
                            ],
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                            spacing=10,
                        ),
                    )
                )
        self._safe_update()

    # ------------------------------------------------------------------
    # Tab 4: Security Guard, Approvals, Connected Devices & Ban Manager
    # ------------------------------------------------------------------

    def _on_approval_toggled(self, e: Any) -> None:
        self.host.set_require_approval(bool(e.control.value))
        self._toast(
            "New viewers now require manual Host approval." if e.control.value else "PIN-verified viewers join automatically.",
            ACCENT_AMBER if e.control.value else TEXT_MUTED,
        )

    def _on_approval_request(self, req: ApprovalRequest) -> None:
        self._refresh_security_view()
        if self._closed or self._pending_dialog_req_id == req.request_id:
            return
        self._pending_dialog_req_id = req.request_id

        def decide(action: str, dlg_ref: ft.AlertDialog) -> None:
            self.guard.resolve_approval(req.request_id, action)
            self._pending_dialog_req_id = None
            self._close_modal(dlg_ref)
            self._refresh_security_view()

        dlg = ft.AlertDialog(
            modal=True,
            bgcolor=BG_CARD,
            title=ft.Row(
                controls=[
                    ft.Icon(ft.Icons.SHIELD, color=ACCENT_AMBER),
                    ft.Text("Approve New Viewer?", color=TEXT_PRIMARY),
                ],
                spacing=8,
            ),
            content=ft.Column(
                tight=True,
                spacing=6,
                controls=[
                    ft.Text(f"Device: {req.device_name}", size=14, weight=ft.FontWeight.W_600, color=TEXT_PRIMARY),
                    ft.Text(f"Type: {req.device_type}", size=12, color=TEXT_MUTED),
                    ft.Text(f"IP Address: {req.ip}", size=12, color=ACCENT_CYAN),
                    ft.Text("PIN was verified. No screen frames will be sent until you approve.", size=11, color=TEXT_DIM),
                ],
            ),
            actions=[
                ft.TextButton(
                    "Deny & Ban IP",
                    style=ft.ButtonStyle(color=ACCENT_RED),
                    on_click=lambda e: decide("ban", dlg),
                ),
                ft.OutlinedButton(
                    content="Deny",
                    on_click=lambda e: decide("deny", dlg),
                ),
                ft.FilledButton(
                    content="Approve",
                    bgcolor=ACCENT_GREEN,
                    color="#06101F",
                    on_click=lambda e: decide("approve", dlg),
                ),
            ],
        )
        self._show_modal(dlg)

    def _refresh_security_view(self) -> None:
        if self._closed:
            return
        self.sec_approval_switch.value = self.guard.require_approval
        self.sec_blackout_switch.value = self.guard.blackout
        self.sec_remote_switch.value = self.guard.allow_remote_control
        self.sec_summary_text.value = (
            f"Room {self.guard.formatted_room_code()}  •  PIN {self.guard.pin}  •  "
            f"Server bind: {self.host.bind_host}:{self.host.port}  •  LAN IP: {self.host.lan_ip}"
        )

        # Pending approvals
        pending = self.guard.list_pending()
        self.pending_container.visible = bool(pending)
        self.pending_col.controls.clear()
        for req in pending:
            self.pending_col.controls.append(
                ft.Container(
                    bgcolor=BG_ROOT,
                    border=ft.Border.all(1, ACCENT_AMBER),
                    border_radius=12,
                    padding=10,
                    content=ft.Row(
                        controls=[
                            ft.Icon(_device_icon(req.device_type), color=ACCENT_AMBER),
                            ft.Column(
                                controls=[
                                    ft.Text(f"{req.device_name} ({req.device_type})", size=13, weight=ft.FontWeight.W_600, color=TEXT_PRIMARY),
                                    ft.Text(f"IP: {req.ip} • Waiting for approval", size=11, color=TEXT_MUTED),
                                ],
                                spacing=1,
                                expand=True,
                            ),
                            ft.FilledButton(
                                content="Approve",
                                bgcolor=ACCENT_GREEN,
                                color="#06101F",
                                on_click=lambda e, rid=req.request_id: self.guard.resolve_approval(rid, "approve"),
                            ),
                            ft.OutlinedButton(
                                content="Deny",
                                on_click=lambda e, rid=req.request_id: self.guard.resolve_approval(rid, "deny"),
                            ),
                            ft.IconButton(
                                icon=ft.Icons.BLOCK,
                                icon_color=ACCENT_RED,
                                tooltip="Deny & Ban IP",
                                on_click=lambda e, rid=req.request_id: self.guard.resolve_approval(rid, "ban"),
                            ),
                        ],
                        wrap=True,
                        spacing=8,
                        vertical_alignment=ft.CrossAxisAlignment.CENTER,
                    ),
                )
            )

        # Connected clients
        clients = self.guard.list_clients()
        self.clients_col.controls.clear()
        if not clients:
            self.clients_col.controls.append(
                ft.Text("No connected viewers yet. Share your QR code or Wi-Fi URL on Tab 1.", size=12, color=TEXT_DIM)
            )
        else:
            for c in clients:
                lat_txt = f"{c.latency_ms:.0f} ms" if c.latency_ms > 0 else "-- ms"
                lat_col = ACCENT_RED if c.latency_ms > 150 else (ACCENT_AMBER if c.latency_ms > 80 else ACCENT_GREEN)
                self.clients_col.controls.append(
                    ft.Container(
                        bgcolor=BG_ROOT,
                        border=ft.Border.all(1, BORDER_SUBTLE),
                        border_radius=12,
                        padding=12,
                        content=ft.Row(
                            controls=[
                                ft.Icon(_device_icon(c.device_type), color=ACCENT_CYAN, size=24),
                                ft.Column(
                                    controls=[
                                        ft.Row(
                                            controls=[
                                                ft.Text(c.device_name, size=13, weight=ft.FontWeight.W_700, color=TEXT_PRIMARY),
                                                _pill(c.device_type, ACCENT_BLUE),
                                                _pill("PENDING" if not c.is_approved else lat_txt, ACCENT_AMBER if not c.is_approved else lat_col),
                                            ],
                                            spacing=6,
                                            wrap=True,
                                        ),
                                        ft.Text(
                                            f"IP {c.ip}  •  Sent {format_bytes(c.bytes_sent)}  •  {c.fps_est:.1f} FPS"
                                            + ("  •  Remote Control ON" if c.can_control else ""),
                                            size=11,
                                            color=TEXT_MUTED,
                                        ),
                                    ],
                                    spacing=3,
                                    expand=True,
                                ),
                                ft.OutlinedButton(
                                    content="Kick",
                                    icon=ft.Icons.PERSON_REMOVE,
                                    style=ft.ButtonStyle(color=ACCENT_AMBER, side=ft.BorderSide(1, ft.Colors.with_opacity(0.45, ACCENT_AMBER))),
                                    on_click=lambda e, sid=c.session_id: self.guard.kick_client(sid),
                                ),
                                ft.FilledButton(
                                    content="Kick & Ban IP",
                                    icon=ft.Icons.BLOCK,
                                    bgcolor=ACCENT_RED,
                                    color=TEXT_PRIMARY,
                                    on_click=lambda e, sid=c.session_id: self.guard.kick_and_ban_ip(sid),
                                ),
                            ],
                            wrap=True,
                            spacing=10,
                            vertical_alignment=ft.CrossAxisAlignment.CENTER,
                        ),
                    )
                )

        # Banned IPs
        banned = self.guard.list_banned_ips()
        self.banned_col.controls.clear()
        if not banned:
            self.banned_col.controls.append(ft.Text("No banned IPs.", size=12, color=TEXT_DIM))
        else:
            for ip in banned:
                self.banned_col.controls.append(
                    ft.Row(
                        controls=[
                            ft.Icon(ft.Icons.BLOCK, color=ACCENT_RED, size=16),
                            ft.Text(ip, size=13, color=TEXT_PRIMARY, expand=True),
                            ft.OutlinedButton(
                                content="Unban",
                                on_click=lambda e, addr=ip: self.guard.unban_ip(addr),
                            ),
                        ],
                        alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                    )
                )

        # Security event log
        events = self.guard.list_events(limit=18)
        self.events_col.controls.clear()
        ev_colors = {"ok": ACCENT_GREEN, "warn": ACCENT_AMBER, "danger": ACCENT_RED, "info": TEXT_MUTED}
        for ev in events:
            ts = time.strftime("%H:%M:%S", time.localtime(ev.timestamp))
            self.events_col.controls.append(
                ft.Text(f"[{ts}]  {ev.message}", size=11, color=ev_colors.get(ev.level, TEXT_MUTED))
            )

        self._safe_update()

    # ------------------------------------------------------------------
    # Graceful Shutdown
    # ------------------------------------------------------------------

    def _on_page_close(self, e: Any = None) -> None:
        self._closed = True
        try:
            self.page.run_task(self._shutdown_async)
        except Exception:
            if self.host.recorder.is_recording:
                self.host.recorder.stop()
            if self.viewer.recorder.is_recording:
                self.viewer.recorder.stop()

    async def _shutdown_async(self) -> None:
        try:
            await self.viewer.disconnect()
        except Exception:
            pass
        try:
            await self.host.stop()
        except Exception:
            pass


def main(page: ft.Page) -> None:
    CastBridgeApp(page)


if __name__ == "__main__":
    ft.run(main)
