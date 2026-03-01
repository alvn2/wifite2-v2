# Wifite2 2026 — Tech Stack & Specifications

---

## Table of Contents

1. [Language & Runtime](#1-language--runtime)
2. [Core Attack Tools](#2-core-attack-tools)
3. [Python Library Stack](#3-python-library-stack)
4. [Web Stack](#4-web-stack)
5. [Database Stack](#5-database-stack)
6. [Hardware Interface Stack](#6-hardware-interface-stack)
7. [Cryptographic Algorithms Used](#7-cryptographic-algorithms-used)
8. [Performance Benchmarks](#8-performance-benchmarks)
9. [System Resource Usage](#9-system-resource-usage)
10. [Compatibility Matrix](#10-compatibility-matrix)

---

## 1. Language & Runtime

| Component | Choice | Version |
|-----------|--------|---------|
| **Primary language** | Python | 3.8–3.11+ |
| **Async framework** | asyncio (stdlib) | 3.8+ |
| **Thread model** | threading.Thread (daemon threads) | stdlib |
| **Data format** | JSON (stdlib json) | stdlib |
| **Process management** | subprocess.Popen | stdlib |

Python was chosen because:
- Existing Wifite2 codebase is Python
- Rapid prototyping of networking/parsing code
- Excellent system call and subprocess support on Linux
- Large ecosystem of security tooling (Scapy, etc.)

---

## 2. Core Attack Tools

These are **external binaries** that Wifite orchestrates:

### Scanning & Capture
| Tool | Version | Purpose |
|------|---------|---------|
| `airodump-ng` | 1.7.0+ | 802.11 packet capture, CSV scan output |
| `hcxdumptool` | 6.2.7+ | PMKID capture, EAPOL recording |
| `hcxpcapngtool` | 6.2.7+ | Convert pcapng → hashcat .hc22000 format |
| `tcpdump` | any | Packet header inspection (fallback) |

### Injection & Deauth
| Tool | Version | Purpose |
|------|---------|---------|
| `aireplay-ng` | 1.7.0+ | Deauth, ARP replay, WEP injection |
| `airbase-ng` | 1.7.0+ | Rogue AP mode (simple) |
| `mdk4` | 4.3+ | Protocol fuzzing / frame flooding |

### WPS Attacks
| Tool | Version | Purpose |
|------|---------|---------|
| `reaver` | 1.6.6+ | WPS PIN + Pixie Dust |
| `bully` | 1.4.00+ | Alternative WPS (sometimes better on locked APs) |

### Cracking
| Tool | Version | Purpose |
|------|---------|---------|
| `hashcat` | 6.2.6+ | GPU-accelerated dictionary/rule/mask cracking |
| `aircrack-ng` | 1.7.0+ | CPU WPA/WEP aircrack (legacy fallback) |
| `asleap` | 2.2+ | MSCHAPv2 offline cracker |

### Rogue Infrastructure
| Tool | Version | Purpose |
|------|---------|---------|
| `hostapd-wpe` | 2.9+ | WPA-Enterprise rogue RADIUS |
| `hostapd` | 2.10+ | Generic rogue AP |
| `dnsmasq` | 2.89+ | DHCP/DNS for Evil Twin |

### Monitoring
| Tool | Version | Purpose |
|------|---------|---------|
| `airmon-ng` | 1.7.0+ | Monitor mode enable/disable |
| `iw` | 5.19+ | Wireless configuration |
| `iwconfig` | any | Interface info |

---

## 3. Python Library Stack

### Required (core features)
```
python3 ≥ 3.8       — Language runtime
stdlib only          — Scan, deauth, capture, crack dispatch: no external deps
```

### Optional (enhanced features)

| Library | Version | Purpose | Install |
|---------|---------|---------|---------|
| `fastapi` | 0.100+ | Web dashboard HTTP + REST API | `pip install fastapi` |
| `uvicorn` | 0.22+ | ASGI server for FastAPI | `pip install uvicorn[standard]` |
| `websockets` | 11.0+ | WebSocket protocol | `pip install websockets` |
| `requests` | 2.28+ | Cloud crack HTTP client | `pip install requests` |
| `scapy` | 2.5+ | Raw 802.11 frame crafting (fuzzer) | `pip install scapy` |
| `pyserial` | 3.5+ | NMEA GPS serial port | `pip install pyserial` |
| `gps3` | 0.33+ | gpsd Python client | `pip install gps3` |
| `RPi.GPIO` | 0.7+ | Raspberry Pi GPIO | `pip install RPi.GPIO` |
| `SoapySDR` | — | SDR hardware interface | `apt install soapysdr` |

---

## 4. Web Stack

### Backend (Python)
| Technology | Role |
|------------|------|
| **FastAPI** | REST API + WebSocket server |
| **uvicorn** | ASGI server (HTTP/1.1 + WebSocket) |
| **asyncio** | Async event loop for WebSocket broadcast |
| **threading.Lock** | Thread-safe shared state between wifite threads |
| **asyncio.run_coroutine_threadsafe** | Bridge: sync → async WebSocket push |

### Frontend (Browser)
| Technology | Role |
|------------|------|
| **Vanilla HTML5** | Structure |
| **Vanilla CSS3** | Styling (CSS custom properties, Grid, Flexbox) |
| **Vanilla JavaScript (ES6+)** | Logic (no framework, no build step) |
| **WebSocket API** | Real-time data from FastAPI backend |
| **Fetch API** | REST requests for attack triggers |

No React, Vue, Angular, or npm. The entire frontend is a single HTML file that works immediately from any browser. Zero build process.

### Wardriving Map
| Technology | Role |
|------------|------|
| **Leaflet.js** | Open-source interactive map library |
| **CartoDB Dark Matter** | Dark-theme map tiles (no API key) |
| **Python http.server** | Built-in lightweight HTTP server |
| **SQLite** | GPS network database |

---

## 5. Database Stack

### SQLite (`~/.wifite/`)
All databases are local SQLite files. No server required.

**`ml_strategy.db`** — Attack history for ML learning
```sql
CREATE TABLE attack_history (
    id          INTEGER PRIMARY KEY,
    bssid_hash  TEXT,        -- SHA256 of BSSID (anonymized)
    enc_type    TEXT,        -- wpa2/wpa3/wep/open
    has_wps     INTEGER,     -- 0 or 1
    num_clients INTEGER,
    signal      INTEGER,     -- dBm
    oui_prefix  TEXT,        -- e.g. "00:1D:0F"
    essid_type  TEXT,        -- business/isp_default/home/generic
    hour_of_day INTEGER,     -- 0-23
    attack_type TEXT,        -- pmkid/handshake/wps_pixie/...
    success     INTEGER,     -- 0 or 1
    duration_s  REAL,        -- seconds taken
    timestamp   TEXT         -- ISO 8601
);
```

**`wardriver.db`** — GPS wardriving records
```sql
CREATE TABLE networks (
    id          INTEGER PRIMARY KEY,
    bssid       TEXT UNIQUE,
    essid       TEXT,
    encryption  TEXT,
    channel     TEXT,
    signal      INTEGER,
    lat         REAL,        -- GPS latitude
    lon         REAL,        -- GPS longitude
    accuracy    REAL,        -- GPS accuracy in meters
    first_seen  TEXT,        -- ISO timestamp
    last_seen   TEXT,
    cracked     INTEGER,     -- 0 or 1
    password    TEXT,        -- NULL or recovered key
    wps         TEXT         -- WPS version or NULL
);
```

---

## 6. Hardware Interface Stack

### Wireless Adapters
```
Userspace Python → subprocess → airmon-ng / iw
                                    │
                               Kernel: mac80211 / cfg80211
                                    │
                               Driver: ath9k / rt2800usb / rtl8812au / ...
                                    │
                               Hardware: RF chipset (AR9271, RTL8812AU, ...)
```

### GPS
```
GPS hardware → /dev/ttyUSB0 (NMEA sentences at 9600 baud)
                    │
             pyserial.Serial → NMEASource.get_fix() → GPSFix object
             OR
             gpsd daemon → gps.gps() (socket API) → GpsdSource.get_fix()
```

### SDR (HackRF / BladeRF)
```
Python sdr_integration.py → SoapySDR Python bindings
                                    │
                              libSoapySDR.so (C++ driver abstraction)
                                    │
                              libhackrf.so / libbladeRF.so
                                    │
                              USB → HackRF One hardware
                                    │
                              DAC → mixer → 1MHz–6GHz RF
```

### Raspberry Pi GPIO
```
headless_mode.py → RPi.GPIO → /dev/gpiomem → GPIO hardware
                                    │
                               PIN 17: START button (pull-up, active LOW)
                               PIN 27: STOP button
                               PIN 22: Status LED (green)
                               PIN 23: Success LED
```

---

## 7. Cryptographic Algorithms Used

### By the tools (for cracking)

| Algorithm | Where used | Wifite's role |
|-----------|-----------|---------------|
| **PBKDF2-HMAC-SHA1** (4096 rounds) | WPA/WPA2 key derivation (PSK → PMK) | Hashcat cracks this |
| **HMAC-SHA1-128** | PMKID derivation from PMK | Hashcat cracks this |
| **HMAC-SHA1** | WPA MIC verification | Used to validate handshake |
| **RC4** | WEP encryption | Trivially broken by aircrack-ng |
| **AES-CCMP** | WPA2 data encryption | Not attacked (only PSK is attacked) |
| **SAE Dragonfly** | WPA3 handshake | Not directly attacked (transition mode exploited) |
| **MSCHAPv2 (NT-hash)** | WPA-Enterprise inner method | Hashcat -m 5600 crack |
| **DH-1024/256** | WPS key exchange | Pixie Dust exploits weak nonce generation |

### By Wifite itself
| Where | What |
|-------|------|
| Session ID generation | SHA-256 of BSSID+ESSID |
| DNS C2 data encoding | Base64 standard encoding |
| Cloud crack API token | Passed in HTTP header (use HTTPS in production) |

---

## 8. Performance Benchmarks

### Hashcat cracking speed (WPA2 hc22000, -w 4)

| Hardware | Speed |
|----------|-------|
| RTX 4090 | ~2,000,000 H/s |
| RTX 3080 | ~900,000 H/s |
| RTX 3060 | ~450,000 H/s |
| RX 7900 XTX | ~1,200,000 H/s |
| M2 Max (Metal) | ~150,000 H/s |
| CPU only (i9-13900K) | ~50,000 H/s |

### OSINT wordlist generation
- 400–600 candidates generated per target
- Generation time: < 100ms (100% local)
- File size: ~15–25 KB

### PMKID capture
- Strong signal (-50 to -60 dBm): 5–30 seconds
- Weak signal (-75 to -85 dBm): 30–120 seconds
- WPA3 transition: same timing

### Smart crack pass (all 4 stages)
- Vendor OUI defaults: ~50ms
- ESSID micro-wordlist: ~200ms
- OSINT wordlist: ~500ms–2s
- Cloud GPU (if configured): variable (10s–60s depending on password)

---

## 9. System Resource Usage

### Idle (scanning only)
| Resource | Usage |
|----------|-------|
| CPU | 2–5% (one core) |
| RAM | 60–120 MB |
| Disk | Minimal (CSV temp files) |
| Network | 0 (monitor mode doesn't TX) |

### During attack
| Resource | Usage |
|----------|-------|
| CPU | 15–30% (hashcat deferred to GPU) |
| GPU | 95–100% (hashcat cracking) |
| RAM | 200–400 MB |
| Disk | Cap file: 1–50 MB per capture |

### Web dashboard
| Resource | Additional Usage |
|----------|-----------------|
| CPU | +1–2% for FastAPI/uvicorn |
| RAM | +20–50 MB for FastAPI |
| Network | ~1 KB/s per connected browser (WebSocket) |

---

## 10. Compatibility Matrix

### OS support

| OS | Core | Web Dashboard | GPS | GPIO | SDR |
|----|------|--------------|-----|------|-----|
| Kali Linux | ✅ Full | ✅ | ✅ | ❌ | ✅ |
| Arch Linux | ✅ Full | ✅ | ✅ | ❌ | ✅ |
| Ubuntu 22.04+ | ✅ Full | ✅ | ✅ | ❌ | ✅ |
| Raspberry Pi OS | ✅ Full | ✅ | ✅ | ✅ | Limited |
| macOS | ⚠️ Limited | ✅ | ⚠️ | ❌ | ⚠️ |
| Windows WSL2 | ⚠️ Limited | ✅ | ❌ | ❌ | ❌ |
| Windows Native | ❌ | ✅ Dashboard only | ❌ | ❌ | ❌ |

### Python version

| Python | Status |
|--------|--------|
| 3.8 | ✅ Supported (minimum) |
| 3.9 | ✅ Supported |
| 3.10 | ✅ Supported |
| 3.11 | ✅ Recommended |
| 3.12 | ✅ Tested |

### Wi-Fi adapter support (chipset)

| Chipset | Monitor | Inject | 5GHz | Notes |
|---------|---------|--------|------|-------|
| AR9271 | ✅ | ✅ | ❌ | Best 2.4GHz support, native kernel |
| RTL8812AU | ✅ | ✅ | ✅ | Most Alfa cards, needs DKMS driver |
| RTL8814AU | ✅ | ✅ | ✅ | AWUS1900, needs DKMS driver |
| MT7612U | ✅ | ✅ | ✅ | Native kernel support in 5.4+ |
| Intel WiFi | ❌ | ❌ | N/A | No monitor/inject support |
| Broadcom BCM43xx | ❌ | ❌ | N/A | Proprietary firmware, no inject |
