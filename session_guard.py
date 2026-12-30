"""
CastBridge Pro — Zero-Trust Room Security & Session Guard (session_guard.py)

Handles:
- 6-digit Room Code & customizable 4-digit Security PIN management
- Zero-trust challenge-response authentication (HMAC-SHA256 + single-use nonce)
- Constant-time secret verification and per-IP brute-force rate limiting
- Ephemeral session bearer tokens for WebSocket and HTTP file/clipboard endpoints
- Optional manual host approval workflow before streaming any frames
- Connected device tracking, latency telemetry, Kick & Ban IP management
- Privacy Blackout / Pause Screen & Remote Control opt-in permission state
- Reliable local Wi-Fi LAN IPv4 auto-detection (zero internet required)
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import secrets
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional


def _is_private_lan_ipv4(ip_str: str) -> bool:
    """Return True if ip_str is a usable private RFC1918 IPv4 address."""
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return ip.is_private and not ip.is_loopback and not ip.is_link_local and not ip.is_unspecified


def _ip_priority(ip_str: str) -> int:
    """Rank LAN IPv4 addresses so Wi-Fi/hotspot 192.168.x.x comes first."""
    if ip_str.startswith("192.168."):
        return 0
    if ip_str.startswith("10."):
        return 1
    if ip_str.startswith("172."):
        return 2
    return 3


def get_candidate_ips() -> list[str]:
    """
    Discover local private IPv4 addresses without requiring internet access.
    Returns candidates sorted by priority, falling back to ['127.0.0.1'].
    """
    found: set[str] = set()

    # Probe routing table via UDP connect (sends zero packets on the network).
    for target in ("10.255.255.255", "192.168.255.255", "172.16.0.1"):
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(0.2)
            sock.connect((target, 1))
            addr = sock.getsockname()[0]
            if _is_private_lan_ipv4(addr):
                found.add(addr)
        except OSError:
            pass
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    # Enumerate addresses bound to hostname.
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET, socket.SOCK_DGRAM):
            addr = str(info[4][0])
            if _is_private_lan_ipv4(addr):
                found.add(addr)
    except OSError:
        pass

    # Also check FQDN resolution on some Linux/macOS setups.
    try:
        fqdn = socket.getfqdn()
        for info in socket.getaddrinfo(fqdn, None, socket.AF_INET):
            addr = str(info[4][0])
            if _is_private_lan_ipv4(addr):
                found.add(addr)
    except OSError:
        pass

    if not found:
        return ["127.0.0.1"]

    return sorted(found, key=lambda ip: (_ip_priority(ip), ip))


def detect_lan_ip() -> str:
    """Auto-detect the best local Wi-Fi LAN IPv4 address with 127.0.0.1 fallback."""
    return get_candidate_ips()[0]


def detect_device_type(user_agent: str = "", hint: str = "") -> str:
    """Classify a connected client as Android, iOS, Desktop, or Web Browser."""
    hint_l = (hint or "").strip().lower()
    ua_l = (user_agent or "").lower()

    if hint_l in ("android", "android_tv"):
        return "Android"
    if hint_l in ("ios", "iphone", "ipad"):
        return "iOS"
    if hint_l in ("desktop", "windows", "macos", "linux"):
        return "Desktop"
    if hint_l in ("web", "browser", "web browser"):
        return "Web Browser"

    if "android" in ua_l:
        return "Android"
    if "iphone" in ua_l or "ipad" in ua_l or "ipod" in ua_l:
        return "iOS"
    if "mozilla/" in ua_l or "chrome/" in ua_l or "safari/" in ua_l or "firefox/" in ua_l:
        return "Web Browser"
    if "castbridge" in ua_l or "python" in ua_l or "aiohttp" in ua_l:
        return "Desktop"
    return "Web Browser"


def compute_pin_proof(pin: str, nonce: str) -> str:
    """
    Compute HMAC-SHA256(key=pin, msg=nonce) hex digest.
    Allows zero-trust PIN verification without sending the raw PIN over LAN.
    """
    return hmac.new(
        pin.strip().encode("utf-8"),
        nonce.strip().encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


@dataclass
class ClientSession:
    session_id: str
    token: str
    ip: str
    device_type: str = "Web Browser"
    device_name: str = "Viewer"
    connected_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    latency_ms: float = 0.0
    fps_est: float = 0.0
    bitrate_kbps: float = 0.0
    bytes_sent: int = 0
    is_approved: bool = True
    is_kicked: bool = False
    can_control: bool = False


@dataclass
class ApprovalRequest:
    request_id: str
    session_id: str
    ip: str
    device_type: str
    device_name: str
    requested_at: float = field(default_factory=time.time)
    event: asyncio.Event = field(default_factory=asyncio.Event)
    decision: Optional[str] = None  # "approve" | "deny" | "ban"


@dataclass
class SecurityEvent:
    timestamp: float
    level: str  # "info" | "ok" | "warn" | "danger"
    message: str


class SessionGuard:
    """
    Thread-safe zero-trust room guard controlling PIN authentication,
    manual viewer approval, IP bans, privacy blackout, and telemetry.
    """

    MAX_FAILED_ATTEMPTS = 5
    LOCKOUT_SECONDS = 15.0
    NONCE_TTL_SECONDS = 90.0
    MAX_NONCES = 256
    MAX_EVENTS = 80

    def __init__(self, room_code: Optional[str] = None, pin: Optional[str] = None) -> None:
        self._lock = threading.RLock()
        self.room_code: str = room_code or self._generate_digits(6)
        self.pin: str = pin if (pin and len(pin) == 4 and pin.isdigit()) else self._generate_digits(4)
        self.require_approval: bool = False
        self.blackout: bool = False
        self.allow_remote_control: bool = False

        self._sessions: dict[str, ClientSession] = {}
        self._token_index: dict[str, str] = {}
        self._pending: dict[str, ApprovalRequest] = {}
        self._banned_ips: set[str] = set()
        self._nonces: dict[str, tuple[str, float]] = {}  # nonce -> (ip, expires_at)
        self._failed_attempts: dict[str, list[float]] = {}
        self._events: list[SecurityEvent] = []

        self._change_listeners: list[Callable[[], Any]] = []
        self._approval_listeners: list[Callable[[ApprovalRequest], Any]] = []
        self._kick_listeners: list[Callable[[ClientSession, str], Any]] = []

        self.log_event("info", f"Room {self.formatted_room_code()} initialized with PIN guard.")

    @staticmethod
    def _generate_digits(length: int) -> str:
        upper = 10**length
        return f"{secrets.randbelow(upper):0{length}d}"

    def add_change_listener(self, cb: Callable[[], Any]) -> None:
        with self._lock:
            if cb not in self._change_listeners:
                self._change_listeners.append(cb)

    def add_approval_listener(self, cb: Callable[[ApprovalRequest], Any]) -> None:
        with self._lock:
            if cb not in self._approval_listeners:
                self._approval_listeners.append(cb)

    def add_kick_listener(self, cb: Callable[[ClientSession, str], Any]) -> None:
        with self._lock:
            if cb not in self._kick_listeners:
                self._kick_listeners.append(cb)

    def _notify_change(self) -> None:
        with self._lock:
            listeners = list(self._change_listeners)
        for cb in listeners:
            try:
                cb()
            except Exception:
                pass

    def _notify_approval(self, req: ApprovalRequest) -> None:
        with self._lock:
            listeners = list(self._approval_listeners)
        for cb in listeners:
            try:
                cb(req)
            except Exception:
                pass

    def _notify_kick(self, session: ClientSession, reason: str) -> None:
        with self._lock:
            listeners = list(self._kick_listeners)
        for cb in listeners:
            try:
                cb(session, reason)
            except Exception:
                pass

    # --- Room & PIN configuration ---

    def formatted_room_code(self) -> str:
        with self._lock:
            code = self.room_code
            return f"{code[:3]} {code[3:]}" if len(code) == 6 else code

    def regenerate_room_code(self) -> str:
        with self._lock:
            self.room_code = self._generate_digits(6)
            code = self.room_code
        self.log_event("info", f"Room code rotated to {self.formatted_room_code()}.")
        self._notify_change()
        return code

    def set_pin(self, new_pin: str) -> tuple[bool, str]:
        cleaned = (new_pin or "").strip()
        if not (len(cleaned) == 4 and cleaned.isdigit()):
            return False, "PIN must be exactly 4 digits (0000–9999)."
        with self._lock:
            self.pin = cleaned
            self._nonces.clear()
        self.log_event("info", "Security PIN updated.")
        self._notify_change()
        return True, cleaned

    def regenerate_pin(self) -> str:
        with self._lock:
            self.pin = self._generate_digits(4)
            self._nonces.clear()
            new_pin = self.pin
        self.log_event("info", "Security PIN randomized.")
        self._notify_change()
        return new_pin

    def set_require_approval(self, enabled: bool) -> None:
        with self._lock:
            self.require_approval = bool(enabled)
        state = "ON" if enabled else "OFF"
        self.log_event("info", f"Manual viewer approval set to {state}.")
        self._notify_change()

    def set_blackout(self, enabled: bool) -> None:
        with self._lock:
            self.blackout = bool(enabled)
        if enabled:
            self.log_event("warn", "Privacy Blackout activated — stream paused.")
        else:
            self.log_event("ok", "Privacy Blackout disabled — stream resumed.")
        self._notify_change()

    def set_allow_remote_control(self, enabled: bool) -> None:
        with self._lock:
            self.allow_remote_control = bool(enabled)
            for s in self._sessions.values():
                s.can_control = self.allow_remote_control
        state = "ENABLED" if enabled else "LOCKED"
        self.log_event("warn" if enabled else "info", f"Remote Slide/Media Control {state}.")
        self._notify_change()

    # --- Event log ---

    def log_event(self, level: str, message: str) -> None:
        entry = SecurityEvent(timestamp=time.time(), level=level, message=message)
        with self._lock:
            self._events.insert(0, entry)
            if len(self._events) > self.MAX_EVENTS:
                self._events = self._events[: self.MAX_EVENTS]

    def list_events(self, limit: int = 30) -> list[SecurityEvent]:
        with self._lock:
            return list(self._events[:limit])

    # --- Rate limit & IP ban ---

    def is_ip_banned(self, ip: str) -> bool:
        with self._lock:
            return ip in self._banned_ips

    def _check_rate_limit(self, ip: str) -> tuple[bool, float]:
        now = time.time()
        with self._lock:
            history = [t for t in self._failed_attempts.get(ip, []) if now - t < self.LOCKOUT_SECONDS]
            self._failed_attempts[ip] = history
            if len(history) >= self.MAX_FAILED_ATTEMPTS:
                retry_after = max(1.0, self.LOCKOUT_SECONDS - (now - history[0]))
                return False, retry_after
            return True, 0.0

    def _record_failure(self, ip: str) -> None:
        now = time.time()
        with self._lock:
            history = [t for t in self._failed_attempts.get(ip, []) if now - t < self.LOCKOUT_SECONDS]
            history.append(now)
            self._failed_attempts[ip] = history

    def _clear_failures(self, ip: str) -> None:
        with self._lock:
            self._failed_attempts.pop(ip, None)

    # --- Challenge-response & PIN verification ---

    def issue_nonce(self, ip: str) -> str:
        now = time.time()
        nonce = secrets.token_hex(16)
        with self._lock:
            expired = [k for k, (_, exp) in self._nonces.items() if exp < now]
            for k in expired:
                self._nonces.pop(k, None)
            while len(self._nonces) >= self.MAX_NONCES:
                oldest = next(iter(self._nonces))
                self._nonces.pop(oldest, None)
            self._nonces[nonce] = (ip, now + self.NONCE_TTL_SECONDS)
        return nonce

    def verify_pin_proof(self, ip: str, nonce: str, proof: str) -> tuple[bool, str]:
        if self.is_ip_banned(ip):
            return False, "Your IP address is banned from this room."

        allowed, retry_after = self._check_rate_limit(ip)
        if not allowed:
            return False, f"Too many invalid PIN attempts. Retry in {int(retry_after)}s."

        now = time.time()
        with self._lock:
            entry = self._nonces.pop(nonce, None)
            pin = self.pin

        if entry is None:
            self._record_failure(ip)
            self.log_event("warn", f"Rejected expired/unknown auth nonce from {ip}.")
            return False, "Authentication challenge expired. Please retry."

        expected_ip, expires_at = entry
        if expires_at < now or (expected_ip and expected_ip != ip):
            self._record_failure(ip)
            self.log_event("warn", f"Rejected mismatched auth challenge from {ip}.")
            return False, "Authentication challenge invalid. Please retry."

        expected_proof = compute_pin_proof(pin, nonce)
        if not hmac.compare_digest(expected_proof, (proof or "").strip().lower()):
            self._record_failure(ip)
            self.log_event("warn", f"Invalid PIN attempt from {ip}.")
            self._notify_change()
            return False, "Incorrect 4-digit security PIN."

        self._clear_failures(ip)
        return True, "OK"

    def verify_pin_plain(self, ip: str, pin: str) -> tuple[bool, str]:
        """Direct constant-time PIN check (for local tests or fallback clients)."""
        if self.is_ip_banned(ip):
            return False, "Your IP address is banned from this room."

        allowed, retry_after = self._check_rate_limit(ip)
        if not allowed:
            return False, f"Too many invalid PIN attempts. Retry in {int(retry_after)}s."

        with self._lock:
            expected = self.pin

        if not hmac.compare_digest(expected, (pin or "").strip()):
            self._record_failure(ip)
            self.log_event("warn", f"Invalid PIN attempt from {ip}.")
            self._notify_change()
            return False, "Incorrect 4-digit security PIN."

        self._clear_failures(ip)
        return True, "OK"

    # --- Sessions & approvals ---

    def create_session(
        self,
        ip: str,
        device_type: str = "Web Browser",
        device_name: str = "Viewer",
        approved: bool = True,
    ) -> ClientSession:
        sid = secrets.token_hex(8)
        token = secrets.token_urlsafe(32)
        clean_name = (device_name or device_type or "Viewer").strip()[:40]
        with self._lock:
            session = ClientSession(
                session_id=sid,
                token=token,
                ip=ip,
                device_type=device_type,
                device_name=clean_name,
                is_approved=approved,
                can_control=self.allow_remote_control,
            )
            self._sessions[sid] = session
            self._token_index[token] = sid
        if approved:
            self.log_event("ok", f"{clean_name} ({device_type}, {ip}) joined the session.")
        else:
            self.log_event("info", f"{clean_name} ({device_type}, {ip}) awaiting host approval.")
        self._notify_change()
        return session

    def get_session(self, session_id: str) -> Optional[ClientSession]:
        with self._lock:
            return self._sessions.get(session_id)

    def get_session_by_token(self, token: Optional[str]) -> Optional[ClientSession]:
        if not token:
            return None
        with self._lock:
            sid = self._token_index.get(token)
            if not sid:
                return None
            sess = self._sessions.get(sid)
            if sess is None or sess.is_kicked or sess.ip in self._banned_ips:
                return None
            return sess

    def request_approval(self, session: ClientSession) -> ApprovalRequest:
        req = ApprovalRequest(
            request_id=secrets.token_hex(6),
            session_id=session.session_id,
            ip=session.ip,
            device_type=session.device_type,
            device_name=session.device_name,
        )
        with self._lock:
            self._pending[req.request_id] = req
        self._notify_change()
        self._notify_approval(req)
        return req

    def resolve_approval(self, request_id: str, action: str) -> bool:
        """Resolve a pending approval request with 'approve', 'deny', or 'ban'."""
        action_l = (action or "").strip().lower()
        if action_l not in ("approve", "deny", "ban"):
            return False

        with self._lock:
            req = self._pending.pop(request_id, None)
            if req is None:
                return False
            sess = self._sessions.get(req.session_id)
            req.decision = action_l
            if action_l == "approve" and sess is not None and sess.ip not in self._banned_ips:
                sess.is_approved = True
                sess.last_seen = time.time()
            elif action_l == "ban":
                self._banned_ips.add(req.ip)
                if sess is not None:
                    sess.is_kicked = True
            elif action_l == "deny":
                if sess is not None:
                    sess.is_kicked = True
            req.event.set()

        if action_l == "approve":
            self.log_event("ok", f"Approved viewer {req.device_name} ({req.ip}).")
        elif action_l == "ban":
            self.log_event("danger", f"Denied and banned IP {req.ip} ({req.device_name}).")
            if sess is not None:
                self._notify_kick(sess, "Denied and banned by host.")
        else:
            self.log_event("warn", f"Denied viewer {req.device_name} ({req.ip}).")
            if sess is not None:
                self._notify_kick(sess, "Connection denied by host.")

        self._notify_change()
        return True

    def cancel_pending_for_session(self, session_id: str) -> None:
        with self._lock:
            to_remove = [rid for rid, r in self._pending.items() if r.session_id == session_id]
            for rid in to_remove:
                req = self._pending.pop(rid)
                req.decision = "deny"
                req.event.set()
        if to_remove:
            self._notify_change()

    def kick_client(self, session_id: str, reason: str = "Removed by host.") -> Optional[ClientSession]:
        with self._lock:
            sess = self._sessions.pop(session_id, None)
            if sess is None:
                return None
            sess.is_kicked = True
            self._token_index.pop(sess.token, None)
        self.cancel_pending_for_session(session_id)
        self.log_event("warn", f"Kicked {sess.device_name} ({sess.ip}).")
        self._notify_kick(sess, reason)
        self._notify_change()
        return sess

    def kick_and_ban_ip(self, session_id: str) -> Optional[ClientSession]:
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                return None
            ip = sess.ip
            self._banned_ips.add(ip)
            same_ip_sids = [sid for sid, s in self._sessions.items() if s.ip == ip]
            kicked_sessions: list[ClientSession] = []
            for sid in same_ip_sids:
                removed = self._sessions.pop(sid, None)
                if removed is not None:
                    removed.is_kicked = True
                    self._token_index.pop(removed.token, None)
                    kicked_sessions.append(removed)

        for removed in kicked_sessions:
            self.cancel_pending_for_session(removed.session_id)
            self._notify_kick(removed, "Your IP address was banned by the host.")

        self.log_event("danger", f"Kicked & banned IP {ip} ({sess.device_name}).")
        self._notify_change()
        return sess

    def ban_ip(self, ip: str) -> None:
        clean = (ip or "").strip()
        if not clean:
            return
        with self._lock:
            self._banned_ips.add(clean)
            to_kick = [sid for sid, s in self._sessions.items() if s.ip == clean]
        for sid in to_kick:
            self.kick_client(sid, "Your IP address was banned by the host.")
        self.log_event("danger", f"Banned IP {clean}.")
        self._notify_change()

    def unban_ip(self, ip: str) -> bool:
        with self._lock:
            if ip in self._banned_ips:
                self._banned_ips.remove(ip)
                self._failed_attempts.pop(ip, None)
                removed = True
            else:
                removed = False
        if removed:
            self.log_event("ok", f"Unbanned IP {ip}.")
            self._notify_change()
        return removed

    def clear_bans(self) -> None:
        with self._lock:
            count = len(self._banned_ips)
            self._banned_ips.clear()
            self._failed_attempts.clear()
        if count:
            self.log_event("info", f"Cleared {count} banned IP(s).")
            self._notify_change()

    def remove_session(self, session_id: str) -> None:
        with self._lock:
            sess = self._sessions.pop(session_id, None)
            if sess is not None:
                self._token_index.pop(sess.token, None)
        self.cancel_pending_for_session(session_id)
        if sess is not None and not sess.is_kicked:
            self.log_event("info", f"{sess.device_name} ({sess.ip}) disconnected.")
            self._notify_change()

    def update_telemetry(
        self,
        session_id: str,
        latency_ms: Optional[float] = None,
        fps: Optional[float] = None,
        bitrate_kbps: Optional[float] = None,
        bytes_sent_delta: int = 0,
    ) -> None:
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                return
            sess.last_seen = time.time()
            if latency_ms is not None and latency_ms >= 0:
                sess.latency_ms = float(latency_ms)
            if fps is not None and fps >= 0:
                sess.fps_est = float(fps)
            if bitrate_kbps is not None and bitrate_kbps >= 0:
                sess.bitrate_kbps = float(bitrate_kbps)
            if bytes_sent_delta > 0:
                sess.bytes_sent += int(bytes_sent_delta)

    def max_viewer_latency_ms(self) -> float:
        now = time.time()
        with self._lock:
            values = [
                s.latency_ms
                for s in self._sessions.values()
                if s.is_approved and not s.is_kicked and (now - s.last_seen) < 10.0 and s.latency_ms > 0
            ]
        return max(values) if values else 0.0

    def active_viewer_count(self) -> int:
        with self._lock:
            return sum(1 for s in self._sessions.values() if s.is_approved and not s.is_kicked)

    def list_clients(self) -> list[ClientSession]:
        with self._lock:
            return [s for s in self._sessions.values() if not s.is_kicked]

    def list_pending(self) -> list[ApprovalRequest]:
        with self._lock:
            return list(self._pending.values())

    def list_banned_ips(self) -> list[str]:
        with self._lock:
            return sorted(self._banned_ips)
