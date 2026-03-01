# Wifite2 2026 — Maintenance Guide

> How to keep this tool sharp, updated, and working over the long term.

---

## Table of Contents

1. [Keeping Tools Updated](#1-keeping-tools-updated)
2. [Wordlist Maintenance](#2-wordlist-maintenance)
3. [Database Maintenance](#3-database-maintenance)
4. [Adapter & Driver Maintenance](#4-adapter--driver-maintenance)
5. [GPU Driver Maintenance](#5-gpu-driver-maintenance)
6. [Log Management](#6-log-management)
7. [Capture File Management](#7-capture-file-management)
8. [Updating Wifite2 Itself](#8-updating-wifite2-itself)
9. [SSL Certificate Renewal (if using HTTPS)](#9-ssl-certificate-renewal-if-using-https)
10. [ML Model Tuning](#10-ml-model-tuning)
11. [Adding New Attack Modules](#11-adding-new-attack-modules)
12. [Testing After Updates](#12-testing-after-updates)
13. [Backup & Restore](#13-backup--restore)
14. [Troubleshooting Regressions](#14-troubleshooting-regressions)

---

## 1. Keeping Tools Updated

### Kali / Debian / Ubuntu

```bash
# Update everything
sudo apt update && sudo apt upgrade -y

# Specifically update aircrack-ng suite
sudo apt install --only-upgrade aircrack-ng hcxtools hcxdumptool hashcat reaver

# Check versions
aircrack-ng --version
hashcat --version
hcxdumptool --version
```

### Arch / Manjaro

```bash
sudo pacman -Syu
# AUR packages (hostapd-wpe):
yay -Syu
```

### Check tool version compatibility

Some versions of hcxdumptool changed their CLI flags between major versions. If you get errors:
```bash
hcxdumptool --help | head -30
# Compare against what wifite/tools/hcxdumptool.py expects
```

If a flag changed, update the corresponding tool wrapper in `wifite/tools/`.

---

## 2. Wordlist Maintenance

### Refresh rockyou.txt with new breach data
```bash
# Download the 2021 compilation (8.4 billion unique passwords):
wget https://github.com/ohmybahgosh/RockYou2021.txt/releases/download/V1/rockyou2021.txt.gz
gunzip rockyou2021.txt.gz
# 92 GB uncompressed — ensure you have space

# Or the filtered version (top 10 million):
wget https://github.com/danielmiessler/SecLists/raw/master/Passwords/Common-Credentials/10-million-password-list-top-1000000.txt
```

### Generate/update vendor default password list
The OSINT module uses hardcoded vendor defaults in `osint_wordlist.py`. Update when new router models with known defaults are discovered:

```python
# In wifite/util/osint_wordlist.py, find VENDOR_BRANDS dict:
VENDOR_BRANDS = {
    # OUI prefix → (brand_name, [default_passwords])
    '00:1D:0F': ('TP-Link', ['admin', 'TP-Link', 'tplink123']),
    # Add new entries here...
}
```

### Update Pixie Dust vulnerable OUI list
```python
# In wifite/util/ml_strategy.py:
PIXIE_DUST_VULN_OUIS = {
    '00:1D:0F', 'E8:DE:27',  # TP-Link
    # Add new vulnerable OUIs discovered from reaver/pixiewps research
}
```

Follow: https://github.com/nicowillis/pixie-dust-vulnerable-list

---

## 3. Database Maintenance

### View ML database statistics
```bash
sqlite3 ~/.wifite/ml_strategy.db << 'EOF'
SELECT attack_type,
       COUNT(*) as total,
       ROUND(AVG(success)*100, 1) as win_pct,
       ROUND(AVG(duration_s), 1) as avg_seconds
FROM attack_history
GROUP BY attack_type
ORDER BY win_pct DESC;
EOF
```

### Clear ML history (reset learning)
```bash
sqlite3 ~/.wifite/ml_strategy.db "DELETE FROM attack_history;"
# Or just delete the file:
rm ~/.wifite/ml_strategy.db
```

### Wardriver DB maintenance
```bash
# Check size
ls -lh ~/.wifite/wardriver.db

# Top 10 most powerful networks logged
sqlite3 ~/.wifite/wardriver.db \
  "SELECT essid, encryption, signal, cracked, lat, lon FROM networks ORDER BY signal DESC LIMIT 10;"

# Count by encryption type
sqlite3 ~/.wifite/wardriver.db \
  "SELECT encryption, COUNT(*) as n FROM networks GROUP BY encryption ORDER BY n DESC;"

# Export and archive
cp ~/.wifite/wardriver.db ~/backup/wardriver_$(date +%Y%m%d).db
```

### Vacuum SQLite (reclaim disk after deletions)
```bash
sqlite3 ~/.wifite/ml_strategy.db "VACUUM;"
sqlite3 ~/.wifite/wardriver.db "VACUUM;"
```

---

## 4. Adapter & Driver Maintenance

### RTL8812AU / RTL8814AU (requires DKMS)
When you update your kernel, DKMS should rebuild automatically. If not:
```bash
# Manually rebuild after kernel update:
sudo dkms autoinstall

# Or reinstall:
cd ~/rtl8812au
sudo make dkms_install

# Verify:
sudo modprobe 8812au
iwconfig  # should list wlan1
```

### Check if adapter is still recognized
```bash
lsusb | grep -i realtek   # RTL adapters
lsusb | grep -i atheros   # AR9271 adapters
dmesg | tail -20           # check for USB errors
```

### Adapter firmware issues
If injection starts failing on a known-good adapter:
```bash
# Force reload driver:
sudo modprobe -r 8812au
sudo modprobe 8812au

# Or full adapter reset:
sudo ip link set wlan1 down
sudo ip link set wlan1 up
```

---

## 5. GPU Driver Maintenance

### NVIDIA

```bash
# Check current driver
nvidia-smi

# Update via apt (Kali):
sudo apt install --only-upgrade nvidia-driver-*

# After update, verify hashcat still works:
hashcat -I
hashcat -b -m 22000
```

### AMD (ROCm)

```bash
# Check ROCm version
rocm-smi

# Update:
sudo apt update && sudo apt install --only-upgrade rocm-opencl-runtime

# If hashcat loses GPU after update:
sudo clinfo  # check OpenCL devices
```

### OpenCL fallback
If GPU breaks, hashcat falls back to CPU. The crack is 50–100× slower but still works.

---

## 6. Log Management

### Default log locations
```
~/.wifite/headless.log          ← Daemon mode log
~/.wifite/headless_results.jsonl ← Cracked results (daemon)
~/.wifite/captured_creds.jsonl   ← Portal credential captures
```

### Rotate logs manually
```bash
# Archive logs monthly
mv ~/.wifite/headless.log ~/.wifite/headless_$(date +%Y%m).log
gzip ~/.wifite/headless_$(date +%Y%m).log
```

### Setup logrotate
```bash
sudo nano /etc/logrotate.d/wifite
```
```
~/.wifite/*.log {
    monthly
    rotate 6
    compress
    missingok
    notifempty
}
```

---

## 7. Capture File Management

Handshake `.cap` and hash `.hc22000` files accumulate in `~/.wifite/`:

### List captures sorted by size
```bash
ls -lhS ~/.wifite/*.cap ~/.wifite/*.hc22000 2>/dev/null
```

### Validate existing captures
```bash
for f in ~/.wifite/*.hc22000; do
    count=$(wc -l < "$f")
    echo "$f: $count hashes"
done
```

### Archive cracked captures
```bash
mkdir -p ~/archive/cracked_caps
# Move captures for already-cracked networks:
while IFS= read -r line; do
    bssid=$(echo "$line" | awk -F'[()]' '{print $2}' | tr ':' '-')
    mv ~/.wifite/*${bssid}* ~/archive/cracked_caps/ 2>/dev/null
done < cracked.txt
```

### Clear all temp captures
```bash
rm ~/.wifite/*.cap ~/.wifite/*.hc22000 ~/.wifite/*.csv 2>/dev/null
```

---

## 8. Updating Wifite2 Itself

```bash
cd /path/to/wifite2
git pull origin master

# Check what changed:
git log --oneline -20
git diff HEAD~1 HEAD -- wifite/

# Run verification after update:
python3 -c "
from wifite.util.smart_crack import SmartCrack
from wifite.util.ml_strategy import AttackBrain
from wifite.ui.web_dashboard import FASTAPI_AVAILABLE
print('Core modules: OK')
print(f'Dashboard available: {FASTAPI_AVAILABLE}')
"
```

### If a dependency breaks after update
```bash
# Reinstall Python deps:
pip3 install -r requirements.txt --upgrade

# Rebuild attack tool wrappers (if CLI flags changed):
python3 -c "
from wifite.tools.hashcat import Hashcat
from wifite.tools.hcxdumptool import HcxDumpTool
"
```

---

## 9. SSL Certificate Renewal (if using HTTPS)

If you deployed with nginx + self-signed cert:
```bash
# Check expiry
openssl x509 -in /etc/ssl/certs/wifite.crt -noout -dates

# Renew (self-signed, 365 more days)
openssl req -x509 -newkey rsa:4096 \
    -keyout /etc/ssl/private/wifite.key \
    -out /etc/ssl/certs/wifite.crt \
    -days 365 -nodes \
    -subj "/CN=wifite.local"

sudo systemctl reload nginx
```

For actual Let's Encrypt (if domain is public):
```bash
sudo certbot renew --nginx
```

---

## 10. ML Model Tuning

The ML model improves automatically as you run attacks. However, you can manually tune:

### View current scoring weights
```python
# In ml_strategy.py, _score_attacks() method
# Edit base scores and bonuses:
scores['pmkid'] = 0.70    # base
# Increase if PMKID is working well in your environment
scores['pmkid'] = 0.80    # tune upward

scores['wps_pixie'] = 0.90  # base for known-vuln OUI
# Decrease if Pixie Dust is rarely working:
scores['wps_pixie'] = 0.70  # tune down
```

### Add new Pixie Dust vulnerable OUIs
```python
# In ml_strategy.py:
PIXIE_DUST_VULN_OUIS.add('XX:YY:ZZ')  # Add new OUI
```

### Add new vendor defaults
```python
# In osint_wordlist.py, VENDOR_BRANDS:
VENDOR_BRANDS['XX:YY:ZZ'] = ('BrandName', ['default1', 'default2'])
```

---

## 11. Adding New Attack Modules

Template for a new attack module:

```python
# wifite/attack/my_new_attack.py
class AttackMyNew:
    """
    Brief description of what this attack does.
    """
    dependency_name = 'required-tool'
    dependency_url  = 'https://github.com/...'

    def __init__(self, target):
        self.target = target
        self.success = False
        self.result_key = None

    def run(self):
        """Returns True if attack succeeded."""
        if not self.is_available():
            from ..util.color import Color
            Color.pl(f'{{!}} {{O}}Missing: {self.dependency_name}{{W}}')
            return False

        # ... attack logic here ...
        return self.success

    @staticmethod
    def is_available():
        from ..util.process import Process
        return Process.exists(AttackMyNew.dependency_name)
```

Register in the attack dispatcher (in `wifite/attack/wpa.py` or scanner):
```python
if Configuration.new_attack_enabled:
    attack = AttackMyNew(target)
    if attack.run():
        return attack.result_key
```

Add CLI flag in `args.py`:
```python
group.add_argument('--new-attack', action='store_true',
    help='Enable my new attack', dest='new_attack_enabled')
```

---

## 12. Testing After Updates

Run the full verification suite:

```bash
cd /path/to/wifite2
python3 -c "
import sys, os
sys.path.insert(0, '.')
os.makedirs(os.path.expanduser('~/.wifite'), exist_ok=True)

from wifite.attack.wpa_enterprise import AttackWPAEnterprise, MSCHAPv2Hash
from wifite.util.portal_cloner import PortalCloner
from wifite.util.sdr_integration import SDRController
from wifite.util.frame_fuzzer import FrameFuzzer, _rand_mac
from wifite.util.dns_tunnel import generate_session_id, DNSC2Client
from wifite.util.swarm_manager import SwarmManager
from wifite.util.ml_strategy import AttackBrain, classify_essid
from wifite.util.headless_mode import HeadlessDaemon
from wifite.util.wardriver import Wardriver, GPSFix, SimulatedGPS

print('[OK] All imports successful')

# Quick smoke tests
h = MSCHAPv2Hash('test', 'aa'*8, 'bb'*16)
assert h.to_hashcat_format()

brain = AttackBrain()
class T:
    bssid='AA:BB:CC:DD:EE:FF'; essid='Test'; encryption='WPA2'
    power=-60; wps=None; clients=[]
rec = brain.recommend(T())
assert rec.confidence > 0

print(f'[OK] ML recommendation: {rec.attack_type} ({rec.confidence:.0%})')
print('[PASS] All tests passed')
"
```

### Run against a test capture file
```bash
# Crack a known test capture (use one of your solved captures):
python3 wifite.py --crack /path/to/test.hc22000 --dict /path/to/wordlist.txt
```

---

## 13. Backup & Restore

### What to back up
```bash
# Credentials and results (most important)
cp cracked.txt ~/backup/
cp ~/.wifite/captured_creds.jsonl ~/backup/
cp ~/.wifite/wpe_*.txt ~/backup/

# Databases
cp ~/.wifite/wardriver.db ~/backup/
cp ~/.wifite/ml_strategy.db ~/backup/

# Captures (large, only if needed)
cp ~/.wifite/*.hc22000 ~/backup/captures/
```

### Full backup script
```bash
#!/bin/bash
BACKUP_DIR=~/backup/wifite_$(date +%Y%m%d_%H%M%S)
mkdir -p $BACKUP_DIR/captures

cp cracked.txt $BACKUP_DIR/ 2>/dev/null
cp ~/.wifite/captured_creds.jsonl $BACKUP_DIR/ 2>/dev/null
cp ~/.wifite/wpe_*.txt $BACKUP_DIR/ 2>/dev/null
cp ~/.wifite/wardriver.db $BACKUP_DIR/ 2>/dev/null
cp ~/.wifite/ml_strategy.db $BACKUP_DIR/ 2>/dev/null
cp ~/.wifite/*.hc22000 $BACKUP_DIR/captures/ 2>/dev/null

echo "Backup complete: $BACKUP_DIR"
du -sh $BACKUP_DIR
```

### Restore
```bash
BACKUP_DIR=~/backup/wifite_20260301_215500
cp $BACKUP_DIR/wardriver.db ~/.wifite/
cp $BACKUP_DIR/ml_strategy.db ~/.wifite/
cp $BACKUP_DIR/cracked.txt .
```

---

## 14. Troubleshooting Regressions

| Symptom | Likely cause | Fix |
|---------|-------------|-----|
| Airodump shows no targets | Adapter not in monitor mode | `airmon-ng start wlan1` |
| PMKID capture takes forever | hcxdumptool version changed flags | Check `hcxdumptool --help` |
| Hashcat out of memory | Wordlist too large for GPU VRAM | Add `--bitmap-max 26` |
| Dashboard WebSocket disconnects | FastAPI/uvicorn version mismatch | `pip install --upgrade fastapi uvicorn` |
| GPS always "No fix" | gpsd not running / wrong device | `systemctl start gpsd; gpsmon` |
| ML scores all 0.3 | Config not initialized at import time | Use `python3 wifite.py` not direct module import |
| hostapd-wpe crashes immediately | Missing cert files | Run `hostapd-wpe -s` to generate certs |
| SDR no TX | SoapySDR not detecting hardware | `SoapySDRUtil --find` |
