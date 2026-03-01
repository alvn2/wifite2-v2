#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
swarm_manager.py — Multi-Adapter Swarm Mode

Controls N wireless adapters simultaneously, each locked to a different channel.
Zero channel-hopping → zero missed handshakes.

Architecture:
  SwarmManager acts as the C&C brain:
    - Discovers all available monitor-mode adapters
    - Assigns each adapter a static channel (or a channel group)
    - Spawns one AirodumpScanner per adapter
    - Merges scan results into a unified target list
    - Assigns attack adapters from the pool when targets are found
    - Captures handshakes on any channel without ever hopping

Example setup (5 adapters):
  wlan1 → ch 1   (all 2.4GHz ch1 traffic)
  wlan2 → ch 6   (all 2.4GHz ch6 traffic)
  wlan3 → ch 11  (all 2.4GHz ch11 traffic)
  wlan4 → ch 36  (5GHz band)
  wlan5 → ch 149 (5GHz band — high channels)

Usage:
    swarm = SwarmManager()
    swarm.discover_adapters()
    swarm.start()          # locks channels, starts all scanners
    targets = swarm.get_unified_targets()
    swarm.assign_attacker(target_bssid)
"""

import os
import time
import subprocess
import threading
from ..config import Configuration
from ..util.color import Color
from ..util.process import Process
from ..util.logger import log_info, log_debug, log_warning

# Default channel assignments by position in adapter list
DEFAULT_CHANNEL_PLAN = [1, 6, 11, 36, 149, 2, 7, 13, 44, 157]

# Common 2.4GHz and 5GHz channels
CHANNELS_2G = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]
CHANNELS_5G = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116,
               132, 136, 140, 149, 153, 157, 161, 165]


class AdapterInfo:
    """Represents one wireless adapter in the swarm."""

    def __init__(self, interface, channel, role='scan'):
        self.interface = interface
        self.channel = channel
        self.role = role    # 'scan' | 'attack' | 'inject' | 'idle'
        self.targets = []
        self.airodump_proc = None
        self.scan_file = None
        self._lock = threading.Lock()

    def __repr__(self):
        return f'<Adapter {self.interface} ch{self.channel} [{self.role}]>'


class SwarmManager:
    """
    Controls a fleet of wireless adapters for simultaneous multi-channel coverage.
    """

    def __init__(self):
        self.adapters = []         # List of AdapterInfo
        self._unified_targets = {}  # bssid → target (merged from all adapters)
        self._lock = threading.Lock()
        self._running = False
        self._scan_threads = {}

    # ──────────────────────────────────────────────────────────────────────────
    # Adapter discovery
    # ──────────────────────────────────────────────────────────────────────────

    def discover_adapters(self):
        """
        Find all wireless interfaces in or capable of monitor mode.
        Returns list of interface name strings.
        """
        found = []
        try:
            result = subprocess.run(['iwconfig'], capture_output=True, text=True, timeout=5)
            # Find all interfaces mentioning IEEE 802.11
            import re
            ifaces = re.findall(r'^(\w+)', result.stdout, re.MULTILINE)
            all_ifaces = re.findall(r'^(\w+)\s+IEEE 802\.11', result.stdout, re.MULTILINE)

            for iface in set(all_ifaces):
                if iface != 'lo':
                    found.append(iface)

        except (FileNotFoundError, subprocess.TimeoutExpired):
            # Fallback: check /sys/class/net
            import os
            for iface in os.listdir('/sys/class/net'):
                if os.path.exists(f'/sys/class/net/{iface}/wireless'):
                    found.append(iface)

        if found:
            Color.pl(f'{{+}} {{G}}Swarm: found {{C}}{len(found)}{{G}} wireless adapter(s): {{W}}{", ".join(found)}')
        else:
            Color.pl('{!} {O}Swarm: no wireless adapters found{W}')

        log_info('SwarmManager', f'Discovered adapters: {found}')
        return found

    def configure_swarm(self, interfaces=None, channel_plan=None):
        """
        Assign channels to adapters.

        Args:
            interfaces: List of interface names (auto-discover if None)
            channel_plan: List of channels (uses DEFAULT_CHANNEL_PLAN if None)

        Returns: List of AdapterInfo objects
        """
        if interfaces is None:
            interfaces = self.discover_adapters()

        if not interfaces:
            Color.pl('{!} {R}Swarm: no adapters available{W}')
            return []

        channel_plan = channel_plan or DEFAULT_CHANNEL_PLAN

        self.adapters = []
        for i, iface in enumerate(interfaces):
            ch = channel_plan[i % len(channel_plan)]
            adapter = AdapterInfo(iface, ch)
            self.adapters.append(adapter)
            Color.pl(f'  {{+}} {{C}}{iface}{{W}} → channel {{G}}{ch}{{W}}')

        log_info('SwarmManager', f'Swarm configured: {len(self.adapters)} adapters')
        return self.adapters

    # ──────────────────────────────────────────────────────────────────────────
    # Monitor mode setup
    # ──────────────────────────────────────────────────────────────────────────

    def enable_monitor_mode(self, adapter):
        """Put an adapter into monitor mode on its assigned channel."""
        iface = adapter.interface
        try:
            # Take down, set monitor mode, bring up, set channel
            subprocess.run(['ip', 'link', 'set', iface, 'down'], check=True, capture_output=True)
            subprocess.run(['iw', iface, 'set', 'type', 'monitor'], check=True, capture_output=True)
            subprocess.run(['ip', 'link', 'set', iface, 'up'], check=True, capture_output=True)
            subprocess.run(['iw', iface, 'set', 'channel', str(adapter.channel)],
                          check=True, capture_output=True)
            log_info('SwarmManager', f'{iface} → monitor mode ch{adapter.channel}')
            return True
        except subprocess.CalledProcessError as e:
            # Try airmon-ng fallback
            try:
                subprocess.run(['airmon-ng', 'start', iface, str(adapter.channel)],
                             check=True, capture_output=True)
                return True
            except Exception:
                log_warning('SwarmManager', f'Monitor mode failed for {iface}: {e}')
                return False

    # ──────────────────────────────────────────────────────────────────────────
    # Swarm start / stop
    # ──────────────────────────────────────────────────────────────────────────

    def start(self):
        """
        Activate the full swarm:
          1. Enable monitor mode on all adapters
          2. Lock each to its assigned channel
          3. Start airodump-ng on each adapter
          4. Begin merging targets into unified list
        """
        if not self.adapters:
            Color.pl('{!} {R}Swarm not configured — call configure_swarm() first{W}')
            return False

        Color.pl(f'\n{{+}} {{G}}Swarm Mode: activating {{C}}{len(self.adapters)}{{G}} adapters...{{W}}')
        self._running = True

        for adapter in self.adapters:
            if self.enable_monitor_mode(adapter):
                t = threading.Thread(
                    target=self._scan_worker, args=(adapter,),
                    name=f'swarm-{adapter.interface}', daemon=True)
                t.start()
                self._scan_threads[adapter.interface] = t

        Color.pl(f'{{+}} {{G}}Swarm active: {{C}}{sum(1 for t in self._scan_threads.values() if t.is_alive())}{{G}} scanners running{{W}}')
        log_info('SwarmManager', f'Swarm started: {len(self._scan_threads)} threads')
        return True

    def stop(self):
        """Stop all swarm scanners."""
        self._running = False
        for adapter in self.adapters:
            if adapter.airodump_proc and adapter.airodump_proc.poll() is None:
                adapter.airodump_proc.terminate()
        Color.pl('{+} {O}Swarm stopped{W}')

    # ──────────────────────────────────────────────────────────────────────────
    # Scan workers
    # ──────────────────────────────────────────────────────────────────────────

    def _scan_worker(self, adapter):
        """Run airodump-ng on one adapter, feed results to unified list."""
        out_prefix = Configuration.temp(f'swarm_{adapter.interface}')
        cmd = [
            'airodump-ng',
            '--channel', str(adapter.channel),
            '--output-format', 'csv',
            '--write', out_prefix,
            '--write-interval', '2',
            adapter.interface
        ]
        try:
            adapter.airodump_proc = subprocess.Popen(
                cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            csv_path = out_prefix + '-01.csv'
            while self._running:
                time.sleep(2)
                self._parse_and_merge(csv_path, adapter)

        except Exception as e:
            log_warning('SwarmManager', f'Scan worker {adapter.interface}: {e}')
        finally:
            if adapter.airodump_proc and adapter.airodump_proc.poll() is None:
                adapter.airodump_proc.terminate()

    def _parse_and_merge(self, csv_path, adapter):
        """Parse airodump CSV and merge new targets into the unified list."""
        if not os.path.exists(csv_path):
            return

        try:
            import csv
            with open(csv_path, 'r', errors='ignore') as f:
                reader = csv.reader(f)
                for row in reader:
                    if len(row) < 14:
                        continue
                    bssid = row[0].strip()
                    if not re.match(r'([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', bssid):
                        continue

                    try:
                        power = int(row[8].strip())
                    except (ValueError, IndexError):
                        power = -100

                    essid = row[13].strip()
                    channel = row[3].strip()
                    enc = row[5].strip()

                    with self._lock:
                        if bssid not in self._unified_targets:
                            self._unified_targets[bssid] = {
                                'bssid': bssid, 'essid': essid,
                                'channel': channel, 'encryption': enc,
                                'power': power, 'seen_by': set(),
                            }
                            log_debug('SwarmManager', f'New target: {essid} ({bssid})')
                        self._unified_targets[bssid]['seen_by'].add(adapter.interface)
                        self._unified_targets[bssid]['power'] = max(
                            power, self._unified_targets[bssid]['power'])

        except Exception as e:
            log_debug('SwarmManager', f'CSV parse error: {e}')

    # ──────────────────────────────────────────────────────────────────────────
    # Target management
    # ──────────────────────────────────────────────────────────────────────────

    def get_unified_targets(self):
        """Return merged target list from all adapters, sorted by signal strength."""
        with self._lock:
            targets = list(self._unified_targets.values())
        return sorted(targets, key=lambda t: t.get('power', -100), reverse=True)

    def assign_attacker(self, bssid):
        """
        Reassign the adapter currently monitoring the target's channel
        to attack mode. A different adapter continues scanning.

        Returns: AdapterInfo of the assigned attack adapter, or None.
        """
        with self._lock:
            target_info = self._unified_targets.get(bssid)
            if not target_info:
                return None
            target_channel = str(target_info.get('channel', ''))

        # Find adapter already on the right channel
        for adapter in self.adapters:
            if str(adapter.channel) == target_channel and adapter.role == 'scan':
                adapter.role = 'attack'
                Color.pl(f'{{+}} {{C}}Swarm: {{G}}{adapter.interface}{{C}} (ch{adapter.channel}) → attack mode{{W}}')
                log_info('SwarmManager', f'{adapter.interface} assigned to attack {bssid}')
                return adapter

        # If no adapter on that channel, use the first idle one and hop
        for adapter in self.adapters:
            if adapter.role == 'scan':
                adapter.role = 'attack'
                adapter.channel = int(target_channel) if target_channel.isdigit() else adapter.channel
                try:
                    subprocess.run(['iw', adapter.interface, 'set', 'channel',
                                   str(adapter.channel)], capture_output=True, timeout=3)
                except Exception:
                    pass
                Color.pl(f'{{+}} {{C}}Swarm: {{G}}{adapter.interface}{{C}} → attack mode (hopped to ch{adapter.channel}){{W}}')
                return adapter

        Color.pl('{!} {O}Swarm: no spare adapters for attack (all busy){W}')
        return None

    def release_attacker(self, adapter):
        """Return an adapter to scan mode after attack completes."""
        adapter.role = 'scan'
        log_info('SwarmManager', f'{adapter.interface} returned to scan mode')

    def status(self):
        """Print current swarm status."""
        targets = self.get_unified_targets()
        active = sum(1 for t in self._scan_threads.values() if t.is_alive())
        Color.pl(f'{{+}} {{G}}Swarm status: {{C}}{active}/{len(self.adapters)}{{G}} adapters active, {{C}}{len(targets)}{{G}} targets found{{W}}')
        for adapter in self.adapters:
            Color.pl(f'  {{C}}{adapter.interface}{{W}} ch{{G}}{adapter.channel}{{W}} [{adapter.role}]')
