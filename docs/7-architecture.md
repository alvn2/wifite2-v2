# Wifite2 2026 — System Architecture

> A complete map of the system: modules, their relationships, data flows, and design decisions.

---

## Table of Contents

1. [Directory Structure](#1-directory-structure)
2. [Module Dependency Graph](#2-module-dependency-graph)
3. [Execution Flow Diagram](#3-execution-flow-diagram)
4. [Thread Architecture](#4-thread-architecture)
5. [Data Model](#5-data-model)
6. [Attack Module Architecture](#6-attack-module-architecture)
7. [Web Dashboard Architecture](#7-web-dashboard-architecture)
8. [2026 Enhancement Layers](#8-2026-enhancement-layers)
9. [Configuration System](#9-configuration-system)
10. [Design Decisions & Rationale](#10-design-decisions--rationale)

---

## 1. Directory Structure

```
wifite2/
├── wifite.py                   ← Entry point: CLI parsing → main loop
├── requirements.txt
├── docs/                       ← This documentation suite
│
└── wifite/
    ├── __init__.py
    ├── args.py                 ← argparse flag definitions
    ├── config.py               ← Global Configuration singleton
    │
    ├── model/                  ← Data models
    │   ├── attack.py           ← Attack base class + result types
    │   ├── target.py           ← Target (AP) object
    │   ├── client.py           ← Client (STA) object
    │   └── handshake.py        ← Handshake capture object
    │
    ├── tools/                  ← External tool wrappers
    │   ├── airodump.py         ← airodump-ng controller
    │   ├── aireplay.py         ← aireplay-ng (deauth, WEP replay)
    │   ├── aircrack.py         ← aircrack-ng CPU cracker
    │   ├── hashcat.py          ← hashcat GPU cracker
    │   ├── hcxdumptool.py      ← PMKID capture
    │   ├── hcxpcapngtool.py    ← pcapng → hc22000 converter
    │   ├── reaver.py           ← WPS Pixie Dust / PIN
    │   ├── bully.py            ← Alternative WPS
    │   └── wpaclean.py         ← Handshake deduplication
    │
    ├── attack/                 ← Attack orchestrators
    │   ├── wep.py              ← WEP attack (IV collection → aircrack)
    │   ├── wpa.py              ← WPA/WPA2 orchestrator
    │   ├── wps.py              ← WPS Pixie/PIN orchestrator
    │   ├── pmkid.py            ← PMKID clientless attack
    │   └── wpa_enterprise.py   ← 802.1X rogue RADIUS [NEW 2026]
    │
    ├── util/                   ← Utility modules
    │   ├── color.py            ← Terminal color formatting
    │   ├── logger.py           ← Logging helpers
    │   ├── process.py          ← Subprocess wrapper
    │   ├── scanner.py          ← Scan loop controller
    │   ├── stealth_deauth.py   ← PMF-aware rate-limited deauth [NEW]
    │   ├── osint_wordlist.py   ← ESSID-based OSINT wordlist gen [NEW]
    │   ├── cloud_crack.py      ← Remote GPU crack client [NEW]
    │   ├── smart_crack.py      ← 4-stage crack pipeline [NEW]
    │   ├── portal_cloner.py    ← Evil twin captive portal [NEW 2026]
    │   ├── sdr_integration.py  ← HackRF/BladeRF raw RF [NEW 2026]
    │   ├── frame_fuzzer.py     ← 802.11 firmware fuzzer [NEW 2026]
    │   ├── dns_tunnel.py       ← DNS C2 persistence [NEW 2026]
    │   ├── swarm_manager.py    ← Multi-adapter swarm [NEW 2026]
    │   ├── ml_strategy.py      ← ML attack recommender [NEW 2026]
    │   ├── headless_mode.py    ← Pi/drone daemon [NEW 2026]
    │   └── wardriver.py        ← GPS wardriving SQLite [NEW 2026]
    │
    └── ui/                     ← User interfaces
        ├── __init__.py         ← Terminal UI (colorized tables)
        ├── web_dashboard.py    ← FastAPI backend [NEW]
        └── web/
            ├── index.html      ← Attack dashboard SPA [NEW]
            └── warmap.html     ← Wardriving map [NEW 2026]
```

---

## 2. Module Dependency Graph

```
wifite.py (entry)
    │
    ├── args.py → config.py
    │
    ├── util/scanner.py
    │       │
    │       ├── tools/airodump.py ─────────── model/target.py
    │       │                                 model/client.py
    │       │
    │       └── util/ml_strategy.py ←─────── SQLite (~/.wifite/ml_strategy.db)
    │               │
    │               └── [recommends attack]
    │
    ├── attack/wpa.py
    │       │
    │       ├── tools/aireplay.py (deauth)
    │       ├── util/stealth_deauth.py
    │       ├── tools/hcxdumptool.py (PMKID)
    │       ├── tools/airodump.py (handshake watch)
    │       ├── model/handshake.py
    │       └── util/smart_crack.py
    │               │
    │               ├── util/osint_wordlist.py
    │               ├── util/cloud_crack.py ──────── remote GPU API
    │               └── tools/hashcat.py
    │
    ├── attack/wpa_enterprise.py
    │       └── hostapd-wpe subprocess
    │
    ├── util/portal_cloner.py
    │       └── dnsmasq / HTTP server
    │
    ├── util/sdr_integration.py
    │       └── SoapySDR Python bindings → HackRF hardware
    │
    ├── util/frame_fuzzer.py
    │       └── scapy / mdk4 subprocess
    │
    ├── util/dns_tunnel.py
    │       └── raw UDP socket (port 53/5353)
    │
    ├── util/swarm_manager.py
    │       └── N × airodump-ng instances (one per adapter)
    │
    ├── util/wardriver.py
    │       ├── util/wardriver.py::NMEASource (pyserial)
    │       ├── util/wardriver.py::GpsdSource (gps3)
    │       └── SQLite (~/.wifite/wardriver.db)
    │
    ├── util/headless_mode.py
    │       ├── RPi.GPIO
    │       └── wifite subprocess (itself, headless)
    │
    └── ui/web_dashboard.py (FastAPI)
            ├── asyncio event loop
            ├── WebSocket broadcast
            └── ui/web/index.html (frontend)
                ui/web/warmap.html (map frontend)
```

---

## 3. Execution Flow Diagram

```
START
  │
  ▼
Parse CLI args (args.py)
  │
  ▼
Initialize Configuration singleton
  │
  ├── --headless? → HeadlessDaemon.start() (daemon loop, GPIO, webhook)
  │
  ├── --web? → Start FastAPI + uvicorn in background thread
  │
  ├── --swarm? → SwarmManager.configure_swarm() + start()
  │
  └── (default) → Interactive scan mode
          │
          ▼
       airmon-ng: enable monitor mode on interface
          │
          ▼
       Airodump: start passive scan → CSV tail loop
          │
          ▼ (Ctrl+C or auto-attack)
       Select target(s)
          │
          ▼
       AI Strategy: AttackBrain.recommend(target)
       → scores all attacks → picks best
          │
          ▼
       Attack loop:
          │
          ├── WEP? ──────────────────────► AttackWEP.run()
          │                                  → aireplay ARP replay
          │                                  → aircrack
          │
          ├── WPS Pixie? ────────────────► reaver --pixie-dust
          │   or WPS PIN? ─────────────► reaver/bully
          │
          ├── PMKID? ─────────────────► hcxdumptool capture
          │                             hcxpcapngtool convert
          │                             smart_crack.quick_crack()
          │                             hashcat -m 22000
          │
          ├── Handshake? ─────────────► StealthDeauth.send()
          │                             airodump watch for WPA handshake
          │                             smart_crack → hashcat
          │
          └── WPA-Enterprise? ────────► AttackWPAEnterprise.run()
                                        hostapd-wpe rogue RADIUS
                                        parse MSCHAPv2 hashes
                                        asleap crack
          │
          ▼
       Result:
          ├── Success → log, save cracked.txt, notify dashboard, notify webhook
          │            → DNS C2: scan local network, deploy beacon to IoT
          │            → Wardriver: mark_cracked() in SQLite
          │
          └── Fail → AttackBrain.record_result(success=False)
                   → try next attack type
                   → skip target if all exhausted

END
```

---

## 4. Thread Architecture

Wifite 2026 is fundamentally multi-threaded:

```
Main Thread
  │ CLI → Configuration → main scan loop → user interaction
  │
  ├─ GPS Poll Thread (daemon)
  │    └─ polls NMEASource or GpsdSource every 2s
  │
  ├─ airodump Thread (daemon, per adapter in swarm mode)
  │    └─ reads CSV, updates shared target list
  │
  ├─ Attack Thread (one per active attack)
  │    └─ runs the attack subprocess chain
  │
  ├─ Hashcat Thread (daemon during cracking)
  │    └─ monitors hashcat stdout for progress/result
  │
  ├─ FastAPI / uvicorn Thread (daemon)
  │    └─ HTTP server (REST + WebSocket)
  │
  ├─ asyncio Event Loop Thread (daemon)
  │    └─ WebSocket broadcast loop
  │
  ├─ DNS C2 Server Thread (daemon, if enabled)
  │    └─ raw UDP socket loop
  │
  └─ Warmap HTTP Server Thread (daemon, if --gps)
       └─ simple HTTP server for warmap.html
```

**Thread safety:**
- `DashboardState` protected by `threading.Lock()`
- `SwarmManager._unified_targets` protected by `threading.Lock()`
- `DNSC2Server.sessions` protected by `threading.Lock()`
- `Wardriver._lock` protects the GPS fix cache
- `AttackBrain._lock` protects the pending command dict

---

## 5. Data Model

### Target (AP)
```python
class Target:
    bssid:       str        # "AA:BB:CC:DD:EE:FF"
    essid:       str        # "HomeNetwork"
    encryption:  str        # "WPA2 CCMP CCMP" / "WEP" / "WPA3"
    channel:     int        # 1–165
    power:       int        # dBm, e.g. -55
    wps:         str|None   # "2.0" or None
    clients:     List[Client]
    handshake:   Handshake|None
```

### Client (STA)
```python
class Client:
    bssid:       str   # Client MAC
    station:     str   # AP BSSID they're associated to
    power:       int   # dBm
```

### Handshake
```python
class Handshake:
    capfile:     str   # path to .cap file
    bssid:       str   # AP MAC
    essid:       str   # AP ESSID
    pmkid:       str|None   # hex PMKID if captured
```

### AttackRecommendation (ML)
```python
class AttackRecommendation:
    attack_type: str    # 'pmkid' | 'handshake' | 'wps_pixie' | ...
    confidence:  float  # 0.0 – 1.0
    reasoning:   str    # Human-readable explanation
```

### GPSFix
```python
class GPSFix:
    lat:       float   # Decimal degrees
    lon:       float
    altitude:  float   # Meters above sea level
    accuracy:  float   # Estimated accuracy in meters
    speed:     float   # km/h
    valid:     bool    # True if lat/lon are non-trivial
```

---

## 6. Attack Module Architecture

All attack modules follow the same pattern:

```python
class AttackXYZ:
    """
    Single responsibility: orchestrate one attack type on one target.
    """
    dependency_name = 'tool-name'   # external tool required
    dependency_url  = 'https://...' # where to get it

    def __init__(self, target: Target):
        self.target = target
        self.success = False

    def run(self) -> bool:
        """
        Orchestrate the attack. Returns True on success.
        Sets self.result_key if a password was recovered.
        """
        # 1. Pre-check (dependency installed?)
        # 2. Setup (config files, temp dirs, processes)
        # 3. Execute (run subprocess, monitor output)
        # 4. Post-process (parse result, clean up)
        # 5. Return success/failure
        pass

    @staticmethod
    def is_available() -> bool:
        """Check if required tool is installed."""
        return Process.exists(AttackXYZ.dependency_name)
```

---

## 7. Web Dashboard Architecture

```
                          Browser
                         ┌───────┐
                         │ index │
                         │ .html │
                         │       │
                         │ JS:   │
                         │ ws.on │
                         │ fetch │
                         └───┬───┘
                             │ WebSocket ws://localhost:8080/ws
                             │ REST GET/POST http://localhost:8080/api/...
                             │
              ┌──────────────▼────────────────────┐
              │       FastAPI (uvicorn ASGI)        │
              │                                    │
              │  @app.websocket('/ws')             │
              │  async def ws_endpoint(ws):        │
              │    send snapshot on connect        │
              │    loop: recv ACKs (keepalive)     │
              │                                    │
              │  @app.get('/api/state')            │
              │  @app.post('/api/attack/{bssid}')  │
              │  ... other REST endpoints           │
              └──────────────┬────────────────────┘
                             │ shared DashboardState
              ┌──────────────▼────────────────────┐
              │          DashboardState            │
              │  (threading.Lock protected)        │
              │                                    │
              │  targets: List[Dict]               │
              │  active_attacks: Dict[bssid, info] │
              │  results: List[Dict]               │
              │  logs: List[Dict]                  │
              │  _websockets: List[WebSocket]      │
              │  _loop: asyncio loop               │
              └──────────────┬────────────────────┘
                             │ write from any thread
              ┌──────────────▼────────────────────┐
              │       Wifite Scan Threads          │
              │  scanner.py, attack/*.py, etc.     │
              │                                    │
              │  dashboard_state.add_target(t)     │
              │  dashboard_state.update_attack(..) │
              │  dashboard_state.add_result(key)   │
              └───────────────────────────────────┘
```

The key bridge: `asyncio.run_coroutine_threadsafe()` lets synchronous attack threads push WebSocket messages to the async event loop without blocking.

---

## 8. 2026 Enhancement Layers

The 2026 upgrades stack on top of the original Wifite2 without breaking backward compatibility:

```
Layer 4: POST-EXPLOITATION
  dns_tunnel.py   ──── DNS C2 persistence after cracking
  portal_cloner.py ─── Captive portal cred harvest (concurrent Evil Twin)

Layer 3: ADVANCED ATTACKS
  wpa_enterprise.py ── 802.1X rogue RADIUS (enterprise networks)
  frame_fuzzer.py ──── Firmware crash → force handshake
  sdr_integration.py ─ Bypass driver limits via raw RF

Layer 2: INTELLIGENCE
  ml_strategy.py ───── AI picks optimal attack order
  osint_wordlist.py ─── Smart wordlist per target
  cloud_crack.py ────── Offload to GPU farm when local fails
  smart_crack.py ────── 4-stage unified crack pipeline

Layer 1: VISIBILITY & CONTROL
  web_dashboard.py ──── Real-time browser dashboard
  wardriver.py ──────── GPS database + map server
  swarm_manager.py ──── Multi-adapter parallel scan
  headless_mode.py ──── Pi/drone daemon with GPIO

Layer 0: ORIGINAL WIFITE2 CORE
  scanner.py, attack/wpa.py, attack/wps.py, tools/...
  (unchanged by 2026 upgrades)
```

---

## 9. Configuration System

`config.py` provides a global singleton `Configuration` class:

```python
class Configuration(object):
    # Core
    interface:     str   # Wireless interface
    wordlist:      str   # Path to wordlist
    verbose:       int   # Verbosity level

    # Attack thresholds
    wpa_attack_timeout:     int  # seconds per WPA attack
    wps_timeout:            int  # seconds per WPS attack
    attack_min_power:       int  # skip targets weaker than N dBm

    # 2026: Web dashboard
    web_host:    str   # Bind address (default: '0.0.0.0')
    web_port:    int   # Port (default: 8080)

    # 2026: Cloud cracking
    cloud_crack_endpoint:   str  # URL of remote GPU API
    cloud_crack_api_key:    str  # Auth token
    cloud_crack_timeout:    int  # Max seconds to wait for remote (default: 3600)

    # 2026: WPA-Enterprise
    wpa_enterprise_timeout: int  # seconds to wait for client (default: 300)

    # 2026: Headless
    headless_webhook: str   # URL to POST crack results to

    # 2026: GPS
    gps_device:    str   # e.g. '/dev/ttyUSB0' (auto-detect if None)
    warmap_port:   int   # Wardriving map HTTP port (default: 8081)
```

Values are populated by `args.py` from CLI flags, then available everywhere via `from ..config import Configuration`.

---

## 10. Design Decisions & Rationale

### Why Python not Rust/Go?
- The existing wifite2 codebase is Python — rewriting would lose all bug fixes and compatibility
- Python subprocess and pipe management is excellent and readable
- The bottleneck is always external tools (hashcat GPU, airodump) not Python code

### Why SQLite for ML history?
- No server required — runs on Pi, embedded, offline
- Transactional — safe to write from multiple threads (with WAL mode)
- Standard library compatibility via `sqlite3`
- Queryable with standard SQL tools

### Why raw UDP DNS server (not dnspython)?
- `dnspython` is an optional dependency
- The raw socket approach works with zero dependencies
- DNS packet format is simple enough to parse manually (12-byte header + labels)
- DNS C2 traffic volume is low enough that performance doesn't matter

### Why FastAPI over Flask/aiohttp?
- Built-in WebSocket support via Starlette
- Automatic OpenAPI docs at `/docs`
- Type hints provide self-documentation
- `run_coroutine_threadsafe` works cleanly with uvicorn's event loop

### Why no React/Vue for frontend?
- Zero build step = deployable immediately on any machine
- No npm, no node_modules, no webpack
- Single HTML file = easy to inspect, modify, or serve from any web server
- Works offline without CDN access (Leaflet.js can be bundled)

### Why Bayesian blending (70% model + 30% history)?
- Pure model: ignores real-world data (might recommend wps_pixie even when it always fails locally)
- Pure history: cold start problem (no data for new network types)
- 70/30 blend: model provides intelligent baseline, history corrects for local conditions
