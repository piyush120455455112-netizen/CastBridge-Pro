# CastBridge Pro

**CastBridge Pro** is a production-ready, all-in-one cross-platform screen-sharing, remote presentation control, two-way clipboard sync, and local Wi-Fi file/APK bridge built with **Python 3.11+ & Flet 1.2.2+**.

A single codebase runs natively on **Windows / macOS / Linux Desktop**, **Android Phones**, and **any Web Browser** (zero-install HTML5 viewer served directly from the Host over local Wi-Fi or hotspot—zero internet required).

---

## Key Features

- **Responsive Dark Cyber-Studio UI (`main.py`)**
  - Material 3 Dark theme (`#0B1120`) with explicit backgrounds and `expand=True` containers (no blank/gray panels on Flet 1.2.2+).
  - Automatically switches between **Desktop `NavigationRail`** (`width >= 860px`) and **Mobile `NavigationBar`** (`width < 860px`).
  - Large **6-digit Room Code**, customizable **4-digit Security PIN**, one-tap **Copy Local Wi-Fi URL**, and inline pure-Python **Base64 QR Code** (`qrcode` + `pillow`).
- **Multi-Monitor Capture & Adaptive Streaming (`stream_host.py`)**
  - Detects all connected monitors (`Monitor 1`, `Monitor 2`, `All Monitors`) plus a **Custom Region** crop dialog and **Whiteboard / Demo Canvas**.
  - Live switching between displays during an active stream without disconnecting viewers.
  - **Android / Mobile Host Fallback**: automatically runs an interactive live telemetry & whiteboard canvas on Android (no `mss` crash).
  - Embedded async `aiohttp` HTTP + WebSocket server bound to `0.0.0.0:8765` (works offline on LAN / hotspot).
  - Adaptive resolution (`1080p`, `720p`, `480p`), frame rate (`15 / 30 / 60 FPS`), JPEG quality (`40%–90%`), and **Auto-Bandwidth Throttle** (lowers quality/resolution/FPS if any viewer's RTT latency exceeds `150 ms`, ramps back up on recovery).
  - **1-Tap Session Recording (`.avi`)** via a pure-Python RIFF MJPEG writer on **both Host and Viewer**—no FFmpeg required.
- **Interactive Viewer, Laser Pointer & Remote Control (`stream_viewer.py` + HTML5 Web Viewer)**
  - Native viewer with **Full-Screen Landscape Mode**, **1-Tap Screenshot Capture**, and live **FPS / Latency (ms) / Bitrate (KB/s)** telemetry.
  - Normalized **Laser Pointer** (Red / Cyan glow) and **Highlighter Strokes** composited onto the Host broadcast & recordings, plus **Clear Annotations**.
  - Opt-in **Allow Remote Slide/Media Control** toggle on Host enabling **Next Slide (`→`)**, **Previous Slide (`←`)**, **Play/Pause (`Space`)**, and **Volume Up/Down** via safe cross-platform input dispatch (`SendInput` on Windows, `osascript` on macOS, `xdotool`/`pactl`/`amixer` on Linux).
  - Zero-install responsive **HTML5 Canvas + WebSocket Web Viewer** at `http://<HOST-IP>:8765/` for iPhones, Smart TVs, and laptops.
- **Two-Way Clipboard Sync & 4 MB Chunked LAN File Drop (`bridge_transfer.py`)**
  - Push text or links between PC, Android, and Web Browser with echo deduplication and history.
  - Stream `.apk`, video, or document drops over local Wi-Fi in **4 MB chunks** with progress bars, atomic `.part` writes, and path-traversal protection.
- **Zero-Trust Room Security (`session_guard.py`)**
  - **HMAC-SHA256 challenge-response PIN authentication** (single-use nonce, constant-time compare, per-IP brute-force cooldown—no raw PIN sent on the wire). Uses pure-JS HMAC-SHA256 in the HTML5 Web Viewer so authentication works on plain `http://192.168.x.x` LAN addresses where `crypto.subtle` is unavailable.
  - Optional **Manual Approve New Viewer** dialog before streaming any frame.
  - Live **Connected Devices** list with device type, IP, latency, and one-tap **Kick** / **Kick & Ban IP**.
  - Instant **Privacy Blackout / Pause Screen** banner.
  - Reliable zero-internet **LAN IPv4 auto-detection** with `127.0.0.1` fallback.

---

## Project Structure

```text
CastBridge_Pro/
├── main.py                        # Responsive Flet 1.2.2+ UI (4 tabs, QR, annotation overlay)
├── stream_host.py                 # Multi-monitor capture, compositor, MJPEG AVI recorder, aiohttp server & HTML5 viewer
├── stream_viewer.py               # Async WS receiver, PIN handshake, annotations, remote control, screenshot & recorder
├── bridge_transfer.py             # Two-way clipboard sync & 4 MB chunked LAN file/APK transfer engine
├── session_guard.py               # Room code/PIN auth, IP ban/kick, manual approval, LAN IP detector
├── requirements.txt               # Cross-platform Python dependencies (no C-compilation blockers)
├── .github/workflows/build_apk.yml# Automated GitHub Actions Android APK build
└── README.md
```

---

## Run on Desktop (Windows / macOS / Linux)

1. **Install Python 3.11+** (3.12 or 3.13 recommended).
2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
3. **Launch CastBridge Pro:**
   ```bash
   flet run main.py
   ```
   *(You can also run it in a local browser UI with `flet run --web main.py`.)*

### Quick Start
1. Open the **Share Screen (Host)** tab and click **Start Hosting**.
2. Scan the inline **QR Code** with a phone or open `http://<YOUR-LAN-IP>:8765/` in any browser on the same Wi-Fi/hotspot—or connect from another device running CastBridge Pro on the **Watch & Control (Viewer)** tab.
3. Enter the **4-digit Security PIN** shown on the Host screen.
4. *(Optional)* Toggle **Allow Remote Slide/Media Control** to let connected phones control slides & media keys, or enable **Manual Approve New Viewer** in **Connected Devices & Security**.

### Local Storage Locations
Recorded sessions (`.avi`), screenshots (`.jpg`), and dropped files are saved inside `CastBridgePro/` under your user home directory (or `FLET_APP_STORAGE_DATA` on Android):
- `CastBridgePro/Transfers/`
- `CastBridgePro/Recordings/`
- `CastBridgePro/Screenshots/`

---

## Build the Android APK via GitHub Actions

This repository includes a ready-to-run workflow at [`.github/workflows/build_apk.yml`](.github/workflows/build_apk.yml) configured for **Flet 1.2+** (Python 3.12 + JDK 21).

1. Push this project to a GitHub repository (`main` or `master` branch).
2. Open the **Actions** tab in GitHub.
3. Select **Build CastBridge Pro Android APK** (runs automatically on push, or click **Run workflow** manually).
4. Once complete, download the **`CastBridge-Pro-APK`** artifact (`build/**/*.apk`), transfer it to your Android phone (or drop it directly via CastBridge Pro!), and install it.

### Local APK Build Command (Optional)
If you have the Android SDK and JDK 21 installed locally:
```bash
flet build apk --yes --project "CastBridge Pro" --org com.castbridge.pro --product "CastBridge Pro"
```

---

## Security & Network Notes

- **LAN Transport:** Because zero-install browsers and Smart TVs on offline hotspots reject self-signed TLS certificates, the embedded server listens on `http://0.0.0.0:8765` (`ws://`). Authentication uses **single-use nonces with HMAC-SHA256 challenge-response** and ephemeral 256-bit bearer tokens—so the raw 4-digit PIN is never transmitted over the network. Use CastBridge Pro on trusted private Wi-Fi/hotspot networks, or place it behind a TLS reverse proxy if exposing it beyond a trusted LAN.
- **Windows Firewall:** On first launch of **Start Hosting**, allow Python/Flet on **Private networks** when Windows Defender prompts (TCP port `8765`).
- **macOS Permissions:** Grant **Screen Recording** permission to capture the desktop and **Accessibility** permission (optional) to allow remote slide/media key control.
- **Linux Remote Control:** Desktop capture uses X11 via `mss` (Wayland sessions without XWayland fall back automatically to the interactive whiteboard canvas). Install `xdotool` (and `pactl`/`amixer` for volume) to enable remote slide/media keys.
- **Android Build Compatibility:** `flet>=1.0.0,<2.0.0`, `aiohttp`, `pillow`, and `qrcode` resolve cleanly with prebuilt Android wheels via Flet's package index. `mss` is excluded on Android via the `platform_system != "Android"` marker and guarded at runtime so Android builds never hit C-compilation failures.
