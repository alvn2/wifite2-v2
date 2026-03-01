# Wifite2 2026 — Setup Guide

> How to install and configure Wifite2 2026 on every major platform.

---

## Table of Contents

1. [Requirements](#1-requirements)
2. [Linux — Arch / Manjaro](#2-linux--arch--manjaro)
3. [Linux — Kali / Parrot (recommended)](#3-linux--kali--parrot-recommended)
4. [Linux — Ubuntu / Debian](#4-linux--ubuntu--debian)
5. [macOS](#5-macos)
6. [Windows (WSL2)](#6-windows-wsl2)
7. [Hardware Requirements](#7-hardware-requirements)
8. [Python Dependencies](#8-python-dependencies)
9. [Optional Tools](#9-optional-tools)
10. [Post-Install Verification](#10-post-install-verification)
11. [Wireless Adapter Setup](#11-wireless-adapter-setup)
12. [Configuration File](#12-configuration-file)

---

## 1. Requirements

### Minimum
| Component | Minimum |
|-----------|---------|
| OS | Linux (kernel 5.4+) |
| Python | 3.8+ |
| RAM | 512 MB |
| Disk | 2 GB |
| Network card | Any card capable of monitor mode |

### Recommended for full features
| Component | Recommended |
|-----------|-------------|
| OS | Kali Linux 2024+ or Arch Linux |
| Python | 3.11+ |
| RAM | 4 GB+ |
| GPU | NVIDIA (CUDA) or AMD (ROCm) for hashcat |
| Network cards | 2–5 USB adapters (Alfa AWUS036ACH / AWUS1900) |
| GPS | Any USB GPS dongle (u-blox 7/8/9) |
| Optional | HackRF One, BladeRF (for SDR mode) |

---

## 2. Linux — Arch / Manjaro

### Step 1: System update
```bash
sudo pacman -Syu
```

### Step 2: Install aircrack-ng suite
```bash
sudo pacman -S aircrack-ng
# Includes: airodump-ng, aireplay-ng, aircrack-ng, airmon-ng
```

### Step 3: Install hcxtools (PMKID capture)
```bash
sudo pacman -S hcxtools hcxdumptool
```

### Step 4: Install hashcat
```bash
sudo pacman -S hashcat
# GPU drivers (NVIDIA):
sudo pacman -S nvidia nvidia-utils opencl-nvidia
# GPU drivers (AMD):
sudo pacman -S rocm-opencl-runtime
```

### Step 5: Install optional tools
```bash
sudo pacman -S reaver  # WPS attacks
sudo pacman -S mdk4    # Frame flooding
sudo pacman -S nmap    # IoT discovery
sudo pacman -S hostapd # Rogue AP (base)

# AUR: hostapd-wpe (WPA-Enterprise attack)
yay -S hostapd-wpe
# Or: paru -S hostapd-wpe
```

### Step 6: Python dependencies
```bash
sudo pacman -S python python-pip

# Clone wifite2
git clone https://github.com/kimocoder/wifite2.git
cd wifite2

# Install Python requirements
pip install -r requirements.txt --user
# Or with pipenv:
pip install --user fastapi uvicorn requests scapy

# GPS (if using gpsd)
pip install --user gps

# SDR (if using HackRF/BladeRF)
sudo pacman -S gnuradio soapysdr soapyhackrf
pip install --user SoapySDR
```

### Step 7: Run Wifite2
```bash
sudo python3 wifite.py --help
```

> **Why sudo?** Monitor mode and raw socket injection require root privileges.

---

## 3. Linux — Kali / Parrot (recommended)

Kali Linux ships with almost everything pre-installed. This is the fastest path.

### Step 1: Update Kali
```bash
sudo apt update && sudo apt full-upgrade -y
```

### Step 2: Install/update aircrack-ng suite
```bash
sudo apt install -y aircrack-ng hcxdumptool hcxtools \
                    reaver bully mdk4 hostapd nmap \
                    hashcat asleap sshpass
```

### Step 3: hostapd-wpe (WPA-Enterprise)
```bash
sudo apt install -y hostapd-wpe
# Config lives at: /etc/hostapd-wpe/
# Certs auto-generated at: /etc/hostapd-wpe/certs/
```

### Step 4: Python
```bash
sudo apt install -y python3 python3-pip
pip3 install fastapi uvicorn requests scapy gps3 pyserial
```

### Step 5: Clone and run
```bash
git clone https://github.com/kimocoder/wifite2.git
cd wifite2
sudo python3 wifite.py
```

Kali users typically have GPU drivers pre-configured. Verify with:
```bash
hashcat --benchmark -m 22000
```

---

## 4. Linux — Ubuntu / Debian

### Step 1: Core tools
```bash
sudo apt update
sudo apt install -y python3 python3-pip git \
    aircrack-ng hcxdumptool hcxtools hashcat \
    reaver mdk4 nmap net-tools iw rfkill
```

### Step 2: hostapd-wpe (build from source on Ubuntu)
```bash
sudo apt install -y build-essential libssl-dev libnl-3-dev \
    libnl-genl-3-dev pkg-config

git clone https://github.com/OpenSecurityResearch/hostapd-wpe
cd hostapd-wpe/hostapd
cp defconfig .config
make -j$(nproc)
sudo make install
```

### Step 3: NVIDIA hashcat GPU (Ubuntu)
```bash
# Add CUDA repo then:
sudo apt install -y nvidia-cuda-toolkit
# Verify: hashcat -I
```

### Step 4: Python packages
```bash
pip3 install --user fastapi uvicorn scapy requests pyserial
```

### Step 5: Clone and run
```bash
git clone https://github.com/kimocoder/wifite2.git
cd wifite2
sudo python3 wifite.py
```

---

## 5. macOS

> ⚠️ macOS has very limited wireless injection support. Most attack features require a compatible USB adapter. Cracking and web dashboard work natively.

### Step 1: Install Homebrew
```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```

### Step 2: Tools
```bash
brew install aircrack-ng hashcat python git
# hcxdumptool (limited macOS support):
brew install hcxtools
```

### Step 3: Python
```bash
pip3 install fastapi uvicorn scapy requests
```

### Step 4: USB adapter driver
For Alfa AWUS036ACH on macOS, install Realtek driver:
- Download from: https://github.com/nickelc/rtl8812au

### Step 5: Clone and run (limited mode)
```bash
git clone https://github.com/kimocoder/wifite2.git
cd wifite2
sudo python3 wifite.py --crack-only  # Offline crack only mode
```

---

## 6. Windows (WSL2)

> ⚠️ Monitor mode over WSL2 does not work natively for wireless injection. However, cracking, warmap, web dashboard, and OSINT wordlists work fine.

### Step 1: Enable WSL2
```powershell
# Run as Administrator in PowerShell:
wsl --install
# Reboot
```

### Step 2: Install Kali Linux from Microsoft Store
Open Microsoft Store → search "Kali Linux" → Install

### Step 3: Inside WSL2 (Kali)
```bash
sudo apt update && sudo apt install -y aircrack-ng hashcat hcxtools python3 python3-pip
pip3 install fastapi uvicorn scapy requests
```

### Step 4: USB adapter passthrough (Windows 11 only)
```powershell
# Install USBIPD-WIN: https://github.com/dorssel/usbipd-win
usbipd list                          # find your adapter
usbipd bind --busid 2-3              # bind the adapter
usbipd attach --wsl --busid 2-3     # attach to WSL2
```

### Step 5: Run
```bash
# Inside WSL2:
git clone https://github.com/kimocoder/wifite2.git
cd wifite2
sudo python3 wifite.py
```

---

## 7. Hardware Requirements

### Wireless Adapters

| Adapter | Chipset | Monitor | Inject | 5GHz | Recommended Use |
|---------|---------|---------|--------|------|-----------------|
| Alfa AWUS036ACH | RTL8812AU | ✅ | ✅ | ✅ | Best all-rounder |
| Alfa AWUS1900 | RTL8814AU | ✅ | ✅ | ✅ | Best for distance |
| Alfa AWUS036NHA | AR9271 | ✅ | ✅ | ❌ | 2.4GHz budget pick |
| Panda PAU09 | RT5572 | ✅ | ✅ | ✅ | Compact |
| TP-Link TL-WN722N v1 | AR9271 | ✅ | ✅ | ❌ | v1 ONLY (v2/v3 don't work) |

> **Critical:** Many cheap adapters claim monitor mode but cannot inject. Always verify with `aireplay-ng --test <interface>`.

### Install adapter drivers (RTL8812AU)
```bash
sudo apt install -y dkms git
git clone https://github.com/aircrack-ng/rtl8812au
cd rtl8812au
sudo make dkms_install
```

### GPU (for hashcat)
| GPU | Hashrate (WPA2 hc22000) |
|-----|------------------------|
| NVIDIA RTX 4090 | ~2,000,000 H/s |
| NVIDIA RTX 3080 | ~900,000 H/s |
| NVIDIA RTX 3060 | ~450,000 H/s |
| AMD RX 7900 XTX | ~1,200,000 H/s |
| AMD RX 6700 XT | ~500,000 H/s |

---

## 8. Python Dependencies

**`requirements.txt`:**
```
# Core (required)
# No pure-Python requirements for basic operation

# Web Dashboard (for --web flag)
fastapi>=0.100.0
uvicorn[standard]>=0.22.0
websockets>=11.0

# Cloud Cracking client
requests>=2.28.0

# Frame Fuzzer
scapy>=2.5.0

# SDR Integration
# SoapySDR (install via system package manager, not pip)

# GPS Wardriving
pyserial>=3.5    # NMEA serial GPS
gps3>=0.33.3     # gpsd Python client

# Raspberry Pi GPIO
RPi.GPIO>=0.7.1  # Only on Raspberry Pi hardware
```

Install all:
```bash
pip3 install fastapi uvicorn websockets requests scapy pyserial gps3
```

---

## 9. Optional Tools

| Tool | Purpose | Install |
|------|---------|---------|
| `hostapd-wpe` | WPA-Enterprise rogue RADIUS | `apt install hostapd-wpe` |
| `asleap` | MSCHAPv2 offline cracker | `apt install asleap` |
| `sshpass` | SSH IoT deployment | `apt install sshpass` |
| `gpsd` | GPS daemon | `apt install gpsd gpsd-clients` |
| `gnuradio` | SDR signal processing | `apt install gnuradio` |
| `gr-ieee802-11` | 802.11 GNU Radio block | Build from source |
| `hackrf` | HackRF tools | `apt install hackrf` |
| `mdk4` | Frame flood fallback | `apt install mdk4` |
| `nmap` | IoT network discovery | `apt install nmap` |
| `bully` | Alternative WPS cracker | `apt install bully` |

---

## 10. Post-Install Verification

Run this to verify everything is installed correctly:

```bash
cd wifite2
python3 -c "
from wifite.util.osint_wordlist import OSINTWordlistGenerator
from wifite.util.smart_crack import SmartCrack
from wifite.util.stealth_deauth import StealthDeauth, StealthDeauthStrategy
from wifite.util.cloud_crack import CloudCrackClient
from wifite.ui.web_dashboard import DashboardState, FASTAPI_AVAILABLE
from wifite.util.ml_strategy import AttackBrain
from wifite.util.wardriver import Wardriver, SimulatedGPS
print('All Python modules: OK')
print(f'FastAPI available: {FASTAPI_AVAILABLE}')
"
```

Check external tools:
```bash
which airodump-ng   # should print /usr/bin/airodump-ng
which aireplay-ng   # should print path
which hashcat       # required for cracking
which hcxdumptool   # required for PMKID
which reaver        # optional: WPS
hashcat -I          # should list your GPU
```

---

## 11. Wireless Adapter Setup

### Put adapter into monitor mode manually
```bash
# Method 1: airmon-ng (easiest)
sudo airmon-ng check kill       # kill interfering processes
sudo airmon-ng start wlan1      # creates wlan1mon
sudo airmon-ng start wlan1 6    # monitor mode on channel 6

# Method 2: iw (lower level)
sudo ip link set wlan1 down
sudo iw dev wlan1 set type monitor
sudo ip link set wlan1 up
sudo iw dev wlan1 set channel 6

# Verify monitor mode:
iwconfig wlan1  # should show "Mode:Monitor"
```

### Verify injection capability
```bash
sudo aireplay-ng --test wlan1mon
# Expected output: "Injection is working!"
```

---

## 12. Configuration File

Wifite stores settings in `~/.wifite2.conf` (auto-created):
```ini
[wifite]
# Wireless interface (auto-detected if not set)
interface = wlan1mon

# Default wordlist
wordlist = /usr/share/wordlists/rockyou.txt

# Cloud cracking
cloud_crack_endpoint = https://your-gpu-rig.com
cloud_crack_api_key = your-secret-token
cloud_crack_timeout = 3600

# Web dashboard
web_host = 0.0.0.0
web_port = 8080

# Attack timing
wpa_attack_timeout = 60
wps_timeout = 300
```

Or set via CLI flags (override config):
```bash
sudo python3 wifite.py \
    -i wlan1mon \
    --dict /usr/share/wordlists/rockyou.txt \
    --cloud-endpoint https://my-rig.com \
    --web \
    --kill
```
