# Wifite2 2026 — Web Dashboard & Warmap Guide

> How the web interface works, how to deploy it, and how to use it remotely.

---

## Table of Contents

1. [Overview](#1-overview)
2. [Attack Dashboard (index.html)](#2-attack-dashboard-indexhtml)
3. [Wardriving Map (warmap.html)](#3-wardriving-map-warmaphtml)
4. [Running Locally](#4-running-locally)
5. [Remote Access (LAN)](#5-remote-access-lan)
6. [Remote Access (Internet / Ngrok)](#6-remote-access-internet--ngrok)
7. [Production Deployment](#7-production-deployment)
8. [Data Handling](#8-data-handling)
9. [WebSocket Protocol](#9-websocket-protocol)
10. [API Endpoints Reference](#10-api-endpoints-reference)

---

## 1. Overview

Wifite2 2026 includes two web interfaces:

| Interface | File | Port | Purpose |
|-----------|------|------|---------|
| Attack Dashboard | `wifite/ui/web/index.html` | 8080 | Real-time attack control and monitoring |
| Wardriving Map | `wifite/ui/web/warmap.html` | 8081 | GPS wardriving heatmap |

**Neither requires any deployment service like Vercel or Netlify.** Both are served by the wifite Python process itself. Just launch wifite and open the URL.

```
Your machine → sudo python3 wifite.py --web
Browser      → http://localhost:8080
```

---

## 2. Attack Dashboard (index.html)

### What it shows

```
┌──── HEADER ─────────────────────────────────────────────────────┐
│ WIFITE2 [2026]    3 Networks  1 Cracked  1 Attacking  Uptime 5m │
├──── NETWORKS ─────────┬──── ACTIVE ATTACKS ────┬──── CRACKED ──┤
│                       │                        │               │
│ [TP-Link_Abcd]        │ HomeNetwork            │ OfficeWifi    │
│ WPA2  -45dBm  ▂▄▆█   │ PMKID ████░░░ 60%      │ myhome123     │
│ [⚡ Attack] [🔇 PMKID]│ Stage: wordlist        │ [Copy]        │
│                       │ 2,345,678 H/s          │               │
│ [HomeNetwork]         │                        │               │
│ WPA2  -55dBm  ▂▄▆░   │                        │               │
│ [⚡ Attack] [🔇 PMKID]│                        │               │
├──── LIVE LOG ─────────────────────────────────────────────────  ┤
│ 21:05:01 [INFO]  PMKID captured for HomeNetwork                 │
│ 21:05:03 [+]     Cracked! Key: myhome123                        │
└─────────────────────────────────────────────────────────────────┘
```

### Network Cards
Each target card shows:
- **ESSID** and encryption badge (color-coded: violet=WPA3, cyan=WPA2, yellow=WPA, red=WEP/Open)
- **Signal strength** in dBm and signal bar visualization
- **Channel**, **client count**, **WPS** version
- **⚡ Attack All** — starts the full AI-selected attack pipeline
- **🔇 PMKID** — clientless capture only (no deauth, fully passive)

Cards glow differently when in states:
- Normal → dark card
- Attacking → accent border pulse animation
- Cracked → green glow

### Attack Progress
Each active attack shows:
- Network name and BSSID
- Current attack stage (vendor defaults → PMKID → handshake → wordlist)
- Hash rate (H/s) if hashcat is running
- Time elapsed

### WebSocket updates
All data streams in real-time via WebSocket. No page refresh needed. The browser maintains a persistent WebSocket connection to `ws://localhost:8080/ws`.

---

## 3. Wardriving Map (warmap.html)

### Launch wardriving mode
```bash
sudo python3 wifite.py --gps --web --warmap-port 8081
# View: http://localhost:8081
```

### Map features

| Feature | Description |
|---------|-------------|
| **Dark map tiles** | CartoDB Dark Matter (no API key needed) |
| **Colored pins** | Green=cracked, Red=open, Yellow=WEP, Cyan=WPA2, Purple=WPA3 |
| **Click popup** | BSSID, encryption, signal, GPS coords, cracked password |
| **Auto-refresh** | Map re-polls `/api/networks` every 5 seconds |
| **Sidebar** | Scrollable network list with filter buttons |
| **Filters** | All / Cracked / Open / WPA3 / GPS-mapped |
| **Stats bar** | Total / Cracked / Open / Mapped counts |
| **Export buttons** | KML (Google Earth) and CSV (Wigle.net) |

### Filter buttons
```
[ALL] [🔑 CRACKED] [🔓 OPEN] [WPA3] [📍 GPS]
```
Click any filter to narrow the sidebar list. Map markers always show all networks.

### Clicking the map
Click any pin → popup shows:
```
HomeNetwork
─────────────────────────────
BSSID        11:22:33:44:55:66
Encryption   WPA2
Channel      6
Signal       -55 dBm
WPS          N/A
First seen   2026-03-01 21:05
─────────────────────────────
🔑 Password  myhome123
─────────────────────────────
1.2345, 36.7891
```

---

## 4. Running Locally

### Dashboard only (no warmap)
```bash
sudo python3 wifite.py --web --kill
# Open: http://localhost:8080
```

### Both interfaces
```bash
sudo python3 wifite.py --web --web-port 8080 --gps --warmap-port 8081 --kill
# Dashboard: http://localhost:8080
# Warmap:    http://localhost:8081
```

### Check if ports are available first
```bash
ss -tlnp | grep 8080
# If occupied, change port: --web-port 9090
```

---

## 5. Remote Access (LAN)

Access the dashboard from your phone, tablet, or another laptop on the same Wi-Fi network.

### Find your machine's IP
```bash
ip addr show | grep 'inet ' | grep -v '127.0.0.1'
# Example output: inet 192.168.1.100/24 brd 192.168.1.255 scope global wlan0
```

### Open on another device
```
http://192.168.1.100:8080
```

No setup needed — the dashboard server already binds to `0.0.0.0` (all interfaces).

### Phone use case
With the dashboard open on your phone, you can:
- Monitor all attack progress from your pocket
- Trigger attacks manually by tapping network cards
- View cracked passwords without touching the laptop
- Watch the wardriving map update as you drive

---

## 6. Remote Access (Internet / Ngrok)

If you want to monitor from outside the LAN (from a hotel room, another city, etc.):

### Option A: Ngrok (easiest)
```bash
# Install ngrok
curl -s https://ngrok-agent.s3.amazonaws.com/ngrok.asc | sudo tee /etc/apt/trusted.gpg.d/ngrok.asc
echo "deb https://ngrok-agent.s3.amazonaws.com buster main" | sudo tee /etc/apt/sources.list.d/ngrok.list
sudo apt install ngrok

# Configure (free account at ngrok.com)
ngrok config add-authtoken YOUR_TOKEN

# Start tunnel
ngrok http 8080
# Output: Forwarding  https://abc123.ngrok.io -> http://localhost:8080
```

Now access via `https://abc123.ngrok.io` from **anywhere in the world**.

### Option B: SSH tunnel
```bash
# From your remote machine (laptop, VPS):
ssh -L 8080:localhost:8080 user@wifite-machine-ip
# Then open: http://localhost:8080
```

### Option C: Tailscale (best for persistent access)
```bash
# On the Wifite machine:
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up

# Now accessible via Tailscale IP from any Tailscale device:
http://100.x.y.z:8080
```

---

## 7. Production Deployment

For permanent deployments (Pi running 24/7 in an office, Pineapple, van, etc.):

### Nginx reverse proxy (optional SSL)
```nginx
server {
    listen 443 ssl;
    server_name wifite.local;

    ssl_certificate /etc/ssl/certs/wifite.crt;
    ssl_certificate_key /etc/ssl/private/wifite.key;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";  # WebSocket
        proxy_set_header Host $host;
    }
}
```

### Self-signed certificate
```bash
openssl req -x509 -newkey rsa:4096 -keyout wifite.key -out wifite.crt -days 365 -nodes
sudo cp wifite.crt /etc/ssl/certs/
sudo cp wifite.key /etc/ssl/private/
```

### Systemd auto-start
```bash
sudo nano /etc/systemd/system/wifite-web.service
```
```ini
[Unit]
Description=Wifite2 Web Dashboard
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/wifite2
ExecStart=/usr/bin/python3 wifite.py --web --web-port 8080 --headless --kill
Restart=on-failure

[Install]
WantedBy=multi-user.target
```
```bash
sudo systemctl enable wifite-web
sudo systemctl start wifite-web
```

---

## 8. Data Handling

### What data is stored where

| Data | Location | Format |
|------|---------|--------|
| Cracked passwords | `./cracked.txt` | Plain text |
| Handshake captures | `~/.wifite/` | `.cap`, `.hc22000` |
| WPE hashes | `~/.wifite/wpe_*.txt` | Hashcat format |
| Captive portal creds | `~/.wifite/captured_creds.jsonl` | JSON lines |
| Wardriving DB | `~/.wifite/wardriver.db` | SQLite |
| ML history | `~/.wifite/ml_strategy.db` | SQLite |
| Headless logs | `~/.wifite/headless.log` | Text log |
| Headless results | `~/.wifite/headless_results.jsonl` | JSON lines |

### Clearing data
```bash
rm -f ./cracked.txt
rm -rf ~/.wifite/
```

### Exporting captures for offline crack
```bash
# Copy all .hc22000 files for offline cracking
cp ~/.wifite/*.hc22000 /external-drive/captures/

# Crack on powerful machine later:
hashcat -m 22000 /external-drive/captures/*.hc22000 rockyou.txt -w 4
```

---

## 9. WebSocket Protocol

The backend broadcasts JSON messages to all connected browser clients.

### Message types

**`snapshot`** — sent on connection, full state dump
```json
{
  "type": "snapshot",
  "data": {
    "targets": [...],
    "active_attacks": [...],
    "results": [...],
    "logs": [...],
    "scan_status": "scanning",
    "interface": "wlan1mon",
    "uptime": 142
  }
}
```

**`targets`** — target list updated
```json
{
  "type": "targets",
  "data": [
    {
      "bssid": "AA:BB:CC:DD:EE:FF",
      "essid": "HomeNetwork",
      "encryption": "WPA2",
      "channel": 6,
      "signal": -55,
      "wps": null,
      "clients": 3
    }
  ]
}
```

**`attack_started`**
```json
{"type": "attack_started", "data": {"bssid": "...", "essid": "...", "attack_type": "pmkid"}}
```

**`attack_progress`**
```json
{"type": "attack_progress", "data": {"bssid": "...", "stage": "wordlist", "progress": 0.63, "hashrate": 1200000}}
```

**`result`** — password cracked
```json
{"type": "result", "data": {"bssid": "...", "essid": "...", "key": "myhome123", "attack_type": "pmkid"}}
```

**`log`**
```json
{"type": "log", "data": {"message": "Cracked: HomeNetwork", "level": "success"}}
```

---

## 10. API Endpoints Reference

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | Serves `index.html` |
| `GET` | `/warmap` | Serves `warmap.html` |
| `WS` | `/ws` | WebSocket connection for real-time updates |
| `GET` | `/api/state` | Full state snapshot (JSON) |
| `GET` | `/api/targets` | Current target list |
| `GET` | `/api/results` | Cracked passwords |
| `GET` | `/api/attacks` | Active attack list |
| `POST` | `/api/attack/{bssid}` | Trigger attack on specific BSSID |
| `POST` | `/api/attack/{bssid}/pmkid` | Trigger PMKID-only attack |
| `POST` | `/api/stop/{bssid}` | Stop attack on BSSID |
| `GET` | `/api/networks` | Wardriver GPS network list |
| `GET` | `/api/export/kml` | Download wardriver.kml |
| `GET` | `/api/export/csv` | Download wardriver.csv |
| `POST` | `/capture` | Captive portal credential submission |
| `GET` | `/static/*` | Static frontend files |

### Example: trigger attack via API
```bash
curl -X POST http://localhost:8080/api/attack/AA:BB:CC:DD:EE:FF

# Response:
{"status": "ok", "message": "Attack started on AA:BB:CC:DD:EE:FF"}
```

### Example: get all results
```bash
curl http://localhost:8080/api/results | python3 -m json.tool
```
